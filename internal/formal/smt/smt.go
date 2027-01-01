// Package smt implements R29 SMT UNSAT proof replay verification, an
// independent pure-Go SMT-LIB 2.7 concrete-model SAT evaluator, and bounded
// verification enforcement.
package smt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/Code000-211/oath/pkg/oath"
)

// Supported SMT solvers, proof formats, and independent proof checkers.
const (
	SolverCVC5     = "cvc5"
	SolverVeriT    = "veriT"
	SolverZ3       = "z3"
	SolverVerus    = "verus"
	SolverBitwuzla = "bitwuzla"

	ProofFormatAlethe = "alethe"
	ProofFormatCPC    = "cpc"
	ProofFormatNone   = "none"

	CheckerCarcara = "carcara"
	CheckerEthos   = "ethos"
)

// VerusAudit captures Verus-specific transitive broadcasts and unproved assumptions (R29).
type VerusAudit struct {
	BroadcastLemmas        []string `json:"broadcast_lemmas,omitempty"`
	ExternalBodies         []string `json:"external_bodies,omitempty"`
	Assumes                []string `json:"assumes,omitempty"`
	Admits                 []string `json:"admits,omitempty"`
	ApprovedExternalBodies []string `json:"approved_external_bodies,omitempty"`
}

// VerusSummary reports sorted Verus audit findings and unapproved assumptions.
type VerusSummary struct {
	BroadcastLemmas          []string `json:"broadcast_lemmas,omitempty"`
	ExternalBodies           []string `json:"external_bodies,omitempty"`
	Assumes                  []string `json:"assumes,omitempty"`
	Admits                   []string `json:"admits,omitempty"`
	UnapprovedExternalBodies []string `json:"unapproved_external_bodies,omitempty"`
	Blocked                  bool     `json:"blocked"`
}

// UNSATProofEvidence binds exact formula/query/proof/solver/checker/transcript
// digests and checker outputs for R29 UNSAT verification.
type UNSATProofEvidence struct {
	Solver                        string      `json:"solver"`
	SolverStatus                  string      `json:"solver_status"`
	SolverVersion                 string      `json:"solver_version,omitempty"`
	SolverDigest                  string      `json:"solver_digest"`
	SafeModeOnly                  bool        `json:"safe_mode_only,omitempty"`
	ProofFormat                   string      `json:"proof_format"`
	ProofBytes                    []byte      `json:"proof_bytes,omitempty"`
	ProofDigest                   string      `json:"proof_digest,omitempty"`
	Checker                       string      `json:"checker,omitempty"`
	CheckerVersion                string      `json:"checker_version,omitempty"`
	CheckerDigest                 string      `json:"checker_digest,omitempty"`
	CheckerExitCode               int         `json:"checker_exit_code"`
	CheckerOutput                 string      `json:"checker_output,omitempty"`
	HoleCount                     int         `json:"hole_count"`
	TrustStepCount                int         `json:"trust_step_count"`
	AllowTrustSteps               bool        `json:"allow_trust_steps,omitempty"`
	QualifiedIndependentProofPath bool        `json:"qualified_independent_proof_path,omitempty"`
	OriginalFormulaBytes          []byte      `json:"original_formula_bytes,omitempty"`
	OriginalFormulaDigest         string      `json:"original_formula_digest"`
	ReconstructedFormulaBytes     []byte      `json:"reconstructed_formula_bytes,omitempty"`
	ReconstructedFormulaDigest    string      `json:"reconstructed_formula_digest"`
	QueryBytes                    []byte      `json:"query_bytes,omitempty"`
	QueryDigest                   string      `json:"query_digest"`
	TranscriptBytes               []byte      `json:"transcript_bytes,omitempty"`
	TranscriptDigest              string      `json:"transcript_digest"`
	Verus                         *VerusAudit `json:"verus,omitempty"`
}

// SMTResult reports the replay classification and verdict of VerifyUNSAT.
type SMTResult struct {
	ReplayStatus   string             `json:"replay_status"` // "replayed" or "unreplayed"
	DomainVerdict  oath.DomainVerdict `json:"domain_verdict"`
	ReasonCode     string             `json:"reason_code"`
	Solver         string             `json:"solver"`
	ProofFormat    string             `json:"proof_format"`
	Checker        string             `json:"checker,omitempty"`
	HoleCount      int                `json:"hole_count"`
	TrustStepCount int                `json:"trust_step_count"`
	VerusSummary   *VerusSummary      `json:"verus_summary,omitempty"`
	Errors         []string           `json:"errors,omitempty"`
}

// SATResult reports the result of independent concrete-model SAT evaluation.
// SubstitutesForUNSAT is always false per R29.
type SATResult struct {
	ReplayStatus        string             `json:"replay_status"` // "replayed" iff complete passing evaluation on solverStatus=="sat"
	DomainVerdict       oath.DomainVerdict `json:"domain_verdict"`
	ReasonCode          string             `json:"reason_code"`
	PremisesChecked     int                `json:"premises_checked"`
	FormulaResult       bool               `json:"formula_result"`
	SubstitutesForUNSAT bool               `json:"substitutes_for_unsat"`
	UnboundVars         []string           `json:"unbound_vars,omitempty"`
	FailedPremises      []int              `json:"failed_premises,omitempty"`
	Errors              []string           `json:"errors,omitempty"`
}

// BoundedEvidence captures exact metadata for a bounded model/solver check (R29).
type BoundedEvidence struct {
	Scope          string       `json:"scope"`
	UnwindBound    oath.Counter `json:"unwind_bound"`
	ActualBound    oath.Counter `json:"actual_bound"`
	Seed           string       `json:"seed"`
	ResourceLimits string       `json:"resource_limits"`
	Platform       string       `json:"platform"`
	ImageDigest    string       `json:"image_digest"`
	SolverStatus   string       `json:"solver_status"`
	ProofRejected  bool         `json:"proof_rejected"`
	TimedOut       bool         `json:"timed_out"`
	Complete       bool         `json:"complete"`
}

// VerifyUNSAT validates UNSAT proof evidence under strict R29 rules:
//   - Binds exact SHA-256 digests of original formula, reconstructed formula,
//     query, proof bytes, solver, checker, and transcript.
//   - Rejects --safe-mode offered as a substitute for proof completeness.
//   - Alethe (cvc5/veriT) + Carcara strict completeness (zero holes/trust steps).
//   - CPC (cvc5) + Ethos explicit "correct" output (strictly rejects "incomplete"
//     even when exit code == 0).
//   - Rejects mismatched checker/format pairs (e.g. Carcara on CPC, Ethos on Alethe).
//   - Reports Z3, Verus, and Bitwuzla without a qualified independent proof
//     replay as "unreplayed" (never falsely "replayed").
//   - Records and audits Verus transitive broadcasts, external_body, assume, admit.
func VerifyUNSAT(ev UNSATProofEvidence) (*SMTResult, error) {
	solver := strings.ToLower(strings.TrimSpace(ev.Solver))
	if solver == "verit" {
		solver = SolverVeriT
	}
	format := strings.ToLower(strings.TrimSpace(ev.ProofFormat))
	checker := strings.ToLower(strings.TrimSpace(ev.Checker))
	status := strings.ToLower(strings.TrimSpace(ev.SolverStatus))

	res := &SMTResult{
		ReplayStatus:   "unreplayed",
		DomainVerdict:  oath.VerdictFail,
		ReasonCode:     oath.ReasonPolicyViolation,
		Solver:         solver,
		ProofFormat:    format,
		Checker:        checker,
		HoleCount:      ev.HoleCount,
		TrustStepCount: ev.TrustStepCount,
	}

	// 1. Validate mandatory SHA-256 bindings and optional raw byte integrity.
	if err := verifyDigestBinding("original_formula_digest", ev.OriginalFormulaDigest, ev.OriginalFormulaBytes, true); err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, nil)
	}
	if err := verifyDigestBinding("reconstructed_formula_digest", ev.ReconstructedFormulaDigest, ev.ReconstructedFormulaBytes, true); err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, nil)
	}
	if err := verifyDigestBinding("query_digest", ev.QueryDigest, ev.QueryBytes, true); err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, nil)
	}
	if err := verifyDigestBinding("solver_digest", ev.SolverDigest, nil, true); err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, nil)
	}
	if err := verifyDigestBinding("transcript_digest", ev.TranscriptDigest, ev.TranscriptBytes, true); err != nil {
		res.Errors = append(res.Errors, err.Error())
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, nil)
	}
	if ev.ProofDigest != "" || len(ev.ProofBytes) > 0 {
		if err := verifyDigestBinding("proof_digest", ev.ProofDigest, ev.ProofBytes, true); err != nil {
			res.Errors = append(res.Errors, err.Error())
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, nil)
		}
	}
	if ev.CheckerDigest != "" {
		if err := verifyDigestBinding("checker_digest", ev.CheckerDigest, nil, true); err != nil {
			res.Errors = append(res.Errors, err.Error())
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, err.Error(), false, nil)
		}
	}

	// 2. Audit Verus transitive broadcasts & assumptions whenever present.
	if ev.Verus != nil || solver == SolverVerus {
		va := ev.Verus
		if va == nil {
			va = &VerusAudit{}
		}
		summary := auditVerus(*va)
		res.VerusSummary = summary
		if summary.Blocked {
			msg := fmt.Sprintf("verus audit blocked: unapproved assumes=%v admits=%v external_bodies=%v", summary.Assumes, summary.Admits, summary.UnapprovedExternalBodies)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}
	}

	// 3. Reject --safe-mode offered as a substitute for proof completeness.
	if ev.SafeModeOnly {
		msg := "--safe-mode does not substitute for complete independent proof replay"
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
	}

	// 4. Verify solver returned UNSAT.
	switch status {
	case "unsat":
	case "timeout":
		res.DomainVerdict = oath.VerdictTimeout
		res.ReasonCode = oath.ReasonIncompleteExecution
		msg := "solver timed out; cannot accept UNSAT proof"
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, msg, false, nil)
	case "unknown":
		res.DomainVerdict = oath.VerdictUnknown
		res.ReasonCode = oath.ReasonIncompleteExecution
		msg := "solver returned unknown; cannot accept UNSAT proof"
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, msg, false, nil)
	default:
		msg := fmt.Sprintf("solver status %q is not unsat", ev.SolverStatus)
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, msg, false, nil)
	}

	// 5. Reject wrong solver names (allowlist).
	switch solver {
	case SolverCVC5, SolverVeriT, SolverZ3, SolverVerus, SolverBitwuzla:
	default:
		msg := fmt.Sprintf("unsupported SMT solver %q", ev.Solver)
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified, msg, false, nil)
	}

	// 6. Z3 / Verus / Bitwuzla are NEVER promoted to "replayed" by an unauthenticated
	// boolean flag; they stay "unreplayed" (and still fail closed if a checker failed).
	if solver == SolverZ3 || solver == SolverVerus || solver == SolverBitwuzla {
		if (format == ProofFormatCPC && checker == CheckerCarcara) || (format == ProofFormatAlethe && checker == CheckerEthos) {
			msg := fmt.Sprintf("mismatched proof checker %q for proof format %q", checker, format)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}
		if ev.CheckerExitCode != 0 {
			msg := fmt.Sprintf("proof checker %q exited with status %d", ev.Checker, ev.CheckerExitCode)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, msg, false, nil)
		}
		if ev.HoleCount < 0 {
			msg := "hole_count must be non-negative"
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, nil)
		}
		if ev.HoleCount > 0 {
			msg := fmt.Sprintf("proof contains %d hole(s); strict zero-hole proof required", ev.HoleCount)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}
		if ev.TrustStepCount < 0 {
			msg := "trust_step_count must be non-negative"
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, nil)
		}
		if ev.TrustStepCount > 0 && !ev.AllowTrustSteps {
			msg := fmt.Sprintf("proof contains %d trust step(s); unpermitted under strict completeness", ev.TrustStepCount)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}
		// If a checker was invoked (or checker output supplied), validate it strictly.
		if checker != "" || strings.TrimSpace(ev.CheckerOutput) != "" || ev.CheckerDigest != "" {
			switch checker {
			case CheckerCarcara:
				if !isCarcaraStrictValid(ev.CheckerOutput) {
					msg := fmt.Sprintf("carcara did not confirm strict hole-free completeness (output=%q)", ev.CheckerOutput)
					res.Errors = append(res.Errors, msg)
					return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
				}
			case CheckerEthos:
				if !isEthosCorrect(ev.CheckerOutput) {
					msg := fmt.Sprintf("ethos output must be exact single-line \"correct\" (rejected output=%q, exit=%d)", ev.CheckerOutput, ev.CheckerExitCode)
					res.Errors = append(res.Errors, msg)
					return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
				}
			default:
				if strings.TrimSpace(ev.CheckerOutput) != "" || checker != "" {
					msg := fmt.Sprintf("unsupported or missing proof checker %q for supplied checker output", ev.Checker)
					res.Errors = append(res.Errors, msg)
					return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
				}
			}
		}
		if ev.QualifiedIndependentProofPath {
			msg := fmt.Sprintf("solver %q cannot earn replayed status via unauthenticated qualified_independent_proof_path flag", ev.Solver)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified, msg, false, nil)
		}
		res.ReplayStatus = "unreplayed"
		res.DomainVerdict = oath.VerdictPass
		res.ReasonCode = oath.ReasonOK
		return res, nil
	}

	// 7. Strict proof format + checker pairing allowlist for replayed proofs.
	switch format {
	case ProofFormatAlethe:
		if checker != CheckerCarcara {
			msg := fmt.Sprintf("alethe proof requires checker %q, got %q", CheckerCarcara, ev.Checker)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}
		if solver != SolverCVC5 && solver != SolverVeriT {
			msg := fmt.Sprintf("solver %q is not qualified for alethe proof replay", ev.Solver)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified, msg, false, nil)
		}
		if err := verifyCommonProofInputs(ev); err != nil {
			res.Errors = append(res.Errors, err.Error())
			return res, err
		}
		if !isCarcaraStrictValid(ev.CheckerOutput) {
			msg := fmt.Sprintf("carcara did not confirm strict hole-free completeness (output=%q)", ev.CheckerOutput)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}

	case ProofFormatCPC:
		if checker != CheckerEthos {
			msg := fmt.Sprintf("cpc proof requires checker %q, got %q", CheckerEthos, ev.Checker)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}
		if solver != SolverCVC5 {
			msg := fmt.Sprintf("solver %q is not qualified for cpc proof replay", ev.Solver)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified, msg, false, nil)
		}
		if err := verifyCommonProofInputs(ev); err != nil {
			res.Errors = append(res.Errors, err.Error())
			return res, err
		}
		if !isEthosCorrect(ev.CheckerOutput) {
			msg := fmt.Sprintf("ethos output must be exact single-line \"correct\" (rejected output=%q, exit=%d)", ev.CheckerOutput, ev.CheckerExitCode)
			res.Errors = append(res.Errors, msg)
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
		}

	default:
		msg := fmt.Sprintf("unsupported or missing proof format %q for independent replay", ev.ProofFormat)
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, msg, false, nil)
	}

	// Only complete zero-hole, zero-trust-step UNSAT proofs earn "replayed" (R29).
	if ev.TrustStepCount > 0 {
		res.ReplayStatus = "unreplayed"
	} else {
		res.ReplayStatus = "replayed"
	}
	res.DomainVerdict = oath.VerdictPass
	res.ReasonCode = oath.ReasonOK
	return res, nil
}

// EvaluateSATModel independently parses and evaluates an SMT-LIB 2.7 formula and
// all premises concretely under model.
//
// Strictly rejects solverStatus == "unknown" (even when get-model returns a
// candidate model) per SMT-LIB 2.7 and R29. Only a complete, passing concrete
// evaluation with solverStatus == "sat" earns ReplayStatus == "replayed".
func EvaluateSATModel(formula string, model map[string]Value, premises []string, solverStatus string) (*SATResult, error) {
	status := strings.ToLower(strings.TrimSpace(solverStatus))
	res := &SATResult{
		ReplayStatus:        "unreplayed",
		DomainVerdict:       oath.VerdictFail,
		ReasonCode:          oath.ReasonPolicyViolation,
		SubstitutesForUNSAT: false,
	}

	if status == "unknown" {
		res.DomainVerdict = oath.VerdictUnknown
		res.ReasonCode = oath.ReasonIncompleteExecution
		msg := "rejecting solver status \"unknown\" with get-model per SMT-LIB 2.7 (R29)"
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, msg, false, nil)
	}
	if status != "sat" {
		msg := fmt.Sprintf("SAT concrete-model evaluation requires solver status \"sat\", got %q", solverStatus)
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonRequiredCaseFailed, msg, false, nil)
	}
	if strings.TrimSpace(formula) == "" {
		msg := "formula must not be empty"
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, nil)
	}
	canonModel, err := canonicalizeModel(model)
	if err != nil {
		msg := fmt.Sprintf("invalid model: %v", err)
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, err)
	}

	ec := &evalContext{
		model:   canonModel,
		unbound: make(map[string]bool),
	}

	// Evaluate every premise concretely.
	for i, prem := range premises {
		expr, err := parseSMTLibExpr(prem)
		if err != nil {
			msg := fmt.Sprintf("premise[%d] parse error: %v", i, err)
			res.Errors = append(res.Errors, msg)
			res.UnboundVars = ec.unboundList()
			return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, err)
		}
		ok, err := ec.evalBool(expr)
		if err != nil {
			msg := fmt.Sprintf("premise[%d] evaluation error: %v", i, err)
			res.Errors = append(res.Errors, msg)
			res.UnboundVars = ec.unboundList()
			return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, msg, false, err)
		}
		res.PremisesChecked++
		if !ok {
			res.FailedPremises = append(res.FailedPremises, i)
			res.Errors = append(res.Errors, fmt.Sprintf("premise[%d] evaluated to false under model", i))
		}
	}

	// Evaluate target formula concretely.
	targetExpr, err := parseSMTLibExpr(formula)
	if err != nil {
		msg := fmt.Sprintf("formula parse error: %v", err)
		res.Errors = append(res.Errors, msg)
		res.UnboundVars = ec.unboundList()
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, err)
	}
	formulaOK, err := ec.evalBool(targetExpr)
	if err != nil {
		msg := fmt.Sprintf("formula evaluation error: %v", err)
		res.Errors = append(res.Errors, msg)
		res.UnboundVars = ec.unboundList()
		return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, msg, false, err)
	}

	res.UnboundVars = ec.unboundList()
	res.FormulaResult = formulaOK

	if len(res.UnboundVars) > 0 {
		msg := fmt.Sprintf("model missing unbound variables: %v", res.UnboundVars)
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, msg, false, nil)
	}
	if len(res.FailedPremises) > 0 {
		msg := fmt.Sprintf("model falsified premises: %v", res.FailedPremises)
		return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, msg, false, nil)
	}
	if !formulaOK {
		msg := "formula evaluated to false under concrete model"
		res.Errors = append(res.Errors, msg)
		return res, oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, msg, false, nil)
	}

	res.ReplayStatus = "replayed"
	res.DomainVerdict = oath.VerdictPass
	res.ReasonCode = oath.ReasonOK
	return res, nil
}

// VerifyBounded verifies bounded-check scope, provenance metadata, completion,
// and bound sufficiency (R29). Strictly rejects insufficient bounds, timeouts,
// unknown results, and rejected proofs.
func VerifyBounded(ev BoundedEvidence, minRequiredBound oath.Counter) error {
	if strings.TrimSpace(ev.Scope) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "bounded verification scope is required", false, nil)
	}
	if strings.TrimSpace(ev.Seed) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "bounded verification seed is required", false, nil)
	}
	if strings.TrimSpace(ev.ResourceLimits) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "bounded verification resource_limits is required", false, nil)
	}
	if strings.TrimSpace(ev.Platform) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "bounded verification platform is required", false, nil)
	}
	if !isLowerHex64(ev.ImageDigest) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "bounded verification image_digest must be a 64-hex sha256 digest", false, nil)
	}
	if ev.TimedOut {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "bounded verification timed out", false, nil)
	}
	if ev.ProofRejected {
		return oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, "bounded verification proof was rejected", false, nil)
	}
	if !ev.Complete {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "bounded verification did not complete", false, nil)
	}

	status := strings.ToLower(strings.TrimSpace(ev.SolverStatus))
	switch status {
	case "unsat", "pass", "verified":
	case "unknown", "timeout":
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, fmt.Sprintf("bounded verification returned %q", ev.SolverStatus), false, nil)
	default:
		return oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, fmt.Sprintf("bounded verification status %q rejected", ev.SolverStatus), false, nil)
	}

	if minRequiredBound == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "min_required_bound must be > 0", false, nil)
	}
	if ev.ActualBound == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, "actual_bound must be > 0", false, nil)
	}
	if ev.UnwindBound == 0 || ev.UnwindBound < minRequiredBound {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("insufficient unwind_bound: %d < required %d", ev.UnwindBound, minRequiredBound), false, nil)
	}
	if ev.ActualBound < minRequiredBound {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade, fmt.Sprintf("insufficient bound: actual %d < required %d", ev.ActualBound, minRequiredBound), false, nil)
	}
	if ev.ActualBound > ev.UnwindBound {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("actual_bound %d exceeds unwind_bound %d", ev.ActualBound, ev.UnwindBound), false, nil)
	}
	return nil
}

func verifyCommonProofInputs(ev UNSATProofEvidence) error {
	if len(ev.ProofBytes) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonIncompleteExecution, "proof bytes must not be empty", false, nil)
	}
	if !isLowerHex64(ev.ProofDigest) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "proof_digest must be a 64-hex sha256 digest", false, nil)
	}
	if !isLowerHex64(ev.CheckerDigest) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "checker_digest must be a 64-hex sha256 digest", false, nil)
	}
	if ev.CheckerExitCode != 0 {
		return oath.NewGateError(oath.StatusFailed, oath.ReasonRequiredCaseFailed, fmt.Sprintf("proof checker %q exited with status %d", ev.Checker, ev.CheckerExitCode), false, nil)
	}
	if ev.HoleCount < 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "hole_count must be non-negative", false, nil)
	}
	if ev.HoleCount > 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("proof contains %d hole(s); strict zero-hole replay required", ev.HoleCount), false, nil)
	}
	if ev.TrustStepCount < 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trust_step_count must be non-negative", false, nil)
	}
	if ev.TrustStepCount > 0 && !ev.AllowTrustSteps {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("proof contains %d trust step(s); unpermitted under strict completeness", ev.TrustStepCount), false, nil)
	}
	return nil
}

func isCarcaraStrictValid(output string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(output))
	if trimmed == "" {
		return false
	}
	badTokens := []string{
		"hole", "holey", "incomplete", "invalid", "error", "unsound",
		"unknown", "timeout", "fail", "trust", "warning", "sorry",
		"assume", "partial",
	}
	for _, tok := range badTokens {
		if strings.Contains(trimmed, tok) {
			return false
		}
	}
	// Accept canonical Carcara strict pass statuses.
	lines := strings.Split(trimmed, "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	switch last {
	case "valid", "ok", "correct", "verified":
		return true
	default:
		return false
	}
}

func isEthosCorrect(output string) bool {
	return strings.ToLower(strings.TrimSpace(output)) == "correct"
}

func auditVerus(va VerusAudit) *VerusSummary {
	approved := make(map[string]bool, len(va.ApprovedExternalBodies))
	for _, e := range va.ApprovedExternalBodies {
		if t := strings.TrimSpace(e); t != "" {
			approved[t] = true
		}
	}
	broadcasts := sortedUnique(va.BroadcastLemmas)
	extBodies := sortedUnique(va.ExternalBodies)
	assumes := sortedUnique(va.Assumes)
	admits := sortedUnique(va.Admits)

	var unapprovedExt []string
	for _, e := range extBodies {
		if !approved[e] {
			unapprovedExt = append(unapprovedExt, e)
		}
	}

	blocked := len(assumes) > 0 || len(admits) > 0 || len(unapprovedExt) > 0
	return &VerusSummary{
		BroadcastLemmas:          broadcasts,
		ExternalBodies:           extBodies,
		Assumes:                  assumes,
		Admits:                   admits,
		UnapprovedExternalBodies: unapprovedExt,
		Blocked:                  blocked,
	}
}

func verifyDigestBinding(name, digest string, data []byte, required bool) error {
	if digest == "" {
		if required {
			return fmt.Errorf("missing required %s", name)
		}
		return nil
	}
	if !isLowerHex64(digest) {
		return fmt.Errorf("%s must be a 64-hex sha256 digest", name)
	}
	if len(data) > 0 {
		sum := sha256.Sum256(data)
		actual := hex.EncodeToString(sum[:])
		if actual != digest {
			return fmt.Errorf("%s bytes sha256 %s does not match declared digest %s", name, actual, digest)
		}
	}
	return nil
}

func sortedUnique(ss []string) []string {
	if len(ss) == 0 {
		return nil
	}
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		if t := strings.TrimSpace(s); t != "" {
			m[t] = true
		}
	}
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

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
