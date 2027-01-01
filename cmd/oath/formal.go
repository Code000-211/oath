package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/Code000-211/oath/internal/formal/lean"
	"github.com/Code000-211/oath/internal/formal/smt"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
)

type formalSummary struct {
	Scope     string                `json:"scope"`
	Action    string                `json:"action"`
	Status    oath.GateStatus       `json:"status"`
	Reason    string                `json:"reason"`
	Retryable bool                  `json:"retryable"`
	Lean      *lean.AuditReport     `json:"lean,omitempty"`
	SMTUNSAT  *smt.SMTResult        `json:"smt_unsat,omitempty"`
	SMTSAT    *smt.SATResult        `json:"smt_sat,omitempty"`
	Roundtrip *spec.RoundtripQueries `json:"roundtrip,omitempty"`
}

func cmdFormal(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("formal", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	leanPath := fs.String("lean", "", "path to Lean audit input JSON (lean.AuditSpec)")
	signersPath := fs.String("allowed-signers", "", "OpenSSH allowed_signers path for Lean challenge verification")
	smtUnsatPath := fs.String("smt-unsat", "", "path to SMT UNSAT proof evidence JSON (smt.UNSATProofEvidence)")
	smtSatFormula := fs.String("smt-sat-formula", "", "SMT-LIB 2.7 formula expression for concrete-model SAT evaluation")
	smtSatModelPath := fs.String("smt-sat-model", "", "path to JSON concrete model map (bool or integer values)")
	smtSatStatus := fs.String("smt-sat-status", "", "solver status (sat|unknown)")
	roundtripPath := fs.String("roundtrip", "", "path to RoundtripInput JSON")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}

	modes := 0
	if *leanPath != "" {
		modes++
	}
	if *smtUnsatPath != "" {
		modes++
	}
	if *smtSatFormula != "" {
		modes++
	}
	if *roundtripPath != "" {
		modes++
	}
	if modes != 1 {
		logDiag(stderr, *quiet, "specify exactly one of --lean, --smt-unsat, --smt-sat-formula, or --roundtrip")
		return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
			Scope:  "formal",
			Action: "invalid",
			Status: oath.StatusInconclusive,
			Reason: oath.ReasonInvalidSignatureOrSchema,
		})
	}

	switch {
	case *leanPath != "":
		raw, err := readFileBounded(*leanPath, maxInputFileBytes)
		if err != nil {
			logDiag(stderr, *quiet, "read --lean %q: %v", *leanPath, err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "lean",
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		var auditSpec lean.AuditSpec
		if err := receipt.DecodeStrictJSON(raw, &auditSpec); err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "decode Lean audit input: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:     "formal",
				Action:    "lean",
				Status:    st,
				Reason:    rc,
				Retryable: retry,
			})
		}
		if strings.TrimSpace(*signersPath) != "" {
			sigRaw, err := readFileBounded(*signersPath, maxInputFileBytes)
			if err != nil {
				logDiag(stderr, *quiet, "read --allowed-signers %q: %v", *signersPath, err)
				return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
					Scope:  "formal",
					Action: "lean",
					Status: oath.StatusInconclusive,
					Reason: oath.ReasonInvalidSignatureOrSchema,
				})
			}
			auditSpec.ChallengeAuth.AllowedSignersRaw = sigRaw
		}
		rep, err := lean.Audit(auditSpec)
		sum := formalSummary{
			Scope:  "formal",
			Action: "lean",
			Lean:   rep,
		}
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			logDiag(stderr, *quiet, "lean audit failed: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		if rep != nil && rep.Passed {
			sum.Status = oath.StatusEligible
			sum.Reason = oath.ReasonOK
		} else {
			sum.Status = oath.StatusPolicyViolation
			sum.Reason = oath.ReasonPolicyViolation
			if rep != nil && rep.ReasonCode != "" {
				sum.Reason = oath.SafeReasonCode(rep.ReasonCode)
			}
		}
		return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)

	case *smtUnsatPath != "":
		raw, err := readFileBounded(*smtUnsatPath, maxInputFileBytes)
		if err != nil {
			logDiag(stderr, *quiet, "read --smt-unsat %q: %v", *smtUnsatPath, err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "smt-unsat",
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		var ev smt.UNSATProofEvidence
		if err := receipt.DecodeStrictJSON(raw, &ev); err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "decode SMT UNSAT input: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:     "formal",
				Action:    "smt-unsat",
				Status:    st,
				Reason:    rc,
				Retryable: retry,
			})
		}
		res, err := smt.VerifyUNSAT(ev)
		sum := formalSummary{
			Scope:    "formal",
			Action:   "smt-unsat",
			SMTUNSAT: res,
		}
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			logDiag(stderr, *quiet, "SMT UNSAT verification failed: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		if res != nil && res.DomainVerdict == oath.VerdictPass {
			sum.Status = oath.StatusEligible
			sum.Reason = oath.SafeReasonCode(res.ReasonCode)
		} else {
			sum.Status = oath.StatusFailed
			sum.Reason = oath.ReasonRequiredCaseFailed
		}
		return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)

	case *smtSatFormula != "":
		if strings.TrimSpace(*smtSatModelPath) == "" || strings.TrimSpace(*smtSatStatus) == "" {
			logDiag(stderr, *quiet, "--smt-sat-formula requires --smt-sat-model and --smt-sat-status")
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "smt-sat",
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		rawModel, err := readFileBounded(*smtSatModelPath, maxInputFileBytes)
		if err != nil {
			logDiag(stderr, *quiet, "read --smt-sat-model %q: %v", *smtSatModelPath, err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "smt-sat",
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		model, err := decodeStrictSMTModel(rawModel)
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "decode SMT SAT model: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:     "formal",
				Action:    "smt-sat",
				Status:    st,
				Reason:    rc,
				Retryable: retry,
			})
		}
		res, err := smt.EvaluateSATModel(*smtSatFormula, model, nil, *smtSatStatus)
		sum := formalSummary{
			Scope:  "formal",
			Action: "smt-sat",
			SMTSAT: res,
		}
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusInconclusive, oath.ReasonIncompleteExecution)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			logDiag(stderr, *quiet, "SMT SAT evaluation failed: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		if res != nil && res.DomainVerdict == oath.VerdictPass {
			sum.Status = oath.StatusEligible
			sum.Reason = oath.ReasonOK
		} else {
			sum.Status = oath.StatusFailed
			sum.Reason = oath.ReasonRequiredCaseFailed
			if res != nil && res.ReasonCode != "" {
				sum.Reason = oath.SafeReasonCode(res.ReasonCode)
			}
		}
		return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)

	default: // *roundtripPath != ""
		raw, err := readFileBounded(*roundtripPath, maxInputFileBytes)
		if err != nil {
			logDiag(stderr, *quiet, "read --roundtrip %q: %v", *roundtripPath, err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "roundtrip",
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		var in spec.RoundtripInput
		if err := receipt.DecodeStrictJSON(raw, &in); err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "decode roundtrip input: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:     "formal",
				Action:    "roundtrip",
				Status:    st,
				Reason:    rc,
				Retryable: retry,
			})
		}
		q, err := spec.GenerateRoundtripQueries(in)
		sum := formalSummary{
			Scope:     "formal",
			Action:    "roundtrip",
			Roundtrip: q,
		}
		if err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			sum.Status, sum.Reason, sum.Retryable = st, rc, retry
			logDiag(stderr, *quiet, "roundtrip query generation failed: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)
		}
		sum.Status = oath.StatusEligible
		sum.Reason = oath.ReasonOK
		return emitFormalResult(*jsonOut, *quiet, stdout, stderr, sum)
	}
}

func decodeStrictSMTModel(raw []byte) (map[string]smt.Value, error) {
	if err := receipt.RejectDuplicateKeys(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid SMT model JSON", false, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing data in SMT model JSON", false, nil)
	}
	if obj == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "SMT model JSON must be an object", false, nil)
	}
	out := make(map[string]smt.Value, len(obj))
	for k, v := range obj {
		switch tv := v.(type) {
		case bool:
			out[k] = smt.BoolVal(tv)
		case json.Number:
			s := tv.String()
			if strings.ContainsAny(s, ".eE") {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
					fmt.Sprintf("SMT model variable %q must be bool or integer, got %q", k, s), false, nil)
			}
			n, ok := new(big.Int).SetString(s, 10)
			if !ok {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
					fmt.Sprintf("SMT model variable %q is not a valid base-10 integer: %q", k, s), false, nil)
			}
			out[k] = smt.BigIntVal(n)
		default:
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("SMT model variable %q has unsupported type %T (want bool or integer)", k, v), false, nil)
		}
	}
	return out, nil
}

func emitFormalResult(jsonOut, quiet bool, stdout, stderr io.Writer, sum formalSummary) int {
	if jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "formal (%s): status=%s reason=%s\n", sum.Action, sum.Status, sum.Reason)
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}
