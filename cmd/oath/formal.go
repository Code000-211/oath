package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/formal/lean"
	"github.com/Code000-211/oath/internal/formal/smt"
	"github.com/Code000-211/oath/internal/gitplumb"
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
	signersPath := fs.String("allowed-signers", "", "external OpenSSH allowed_signers path for Lean challenge verification")
	repoDir := fs.String("repo", "", "optional Git repository path (to load protected base B's .oath/allowed_signers + .oath/revocations)")
	baseRev := fs.String("base", "", "optional protected base commit/rev B (used with --repo for Lean trust anchors)")
	smtUnsatPath := fs.String("smt-unsat", "", "path to SMT UNSAT proof evidence JSON (smt.UNSATProofEvidence)")
	requireReplay := fs.Bool("require-replay", true, "require replay_status=='replayed' for eligible SMT UNSAT exit 0")
	smtSatFormula := fs.String("smt-sat-formula", "", "SMT-LIB 2.7 formula expression for concrete-model SAT evaluation")
	smtSatModelPath := fs.String("smt-sat-model", "", "path to JSON concrete model map (bool or integer values)")
	smtSatStatus := fs.String("smt-sat-status", "", "solver status (sat|unknown)")
	var satPremises stringListFlag
	fs.Var(&satPremises, "smt-sat-premise", "optional SMT-LIB 2.7 premise formula for SAT model evaluation (repeatable)")
	roundtripPath := fs.String("roundtrip", "", "path to RoundtripInput JSON")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}
	if len(fs.Args()) > 0 {
		logDiag(stderr, *quiet, "unexpected positional arguments: %v", fs.Args())
		return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
			Scope:  "formal",
			Action: "invalid",
			Status: oath.StatusPolicyViolation,
			Reason: oath.ReasonPolicyViolation,
		})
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
		// P0-12: Unconditionally reject embedded allowed_signers_raw inside untrusted --lean JSON.
		if len(bytes.TrimSpace(auditSpec.ChallengeAuth.AllowedSignersRaw)) > 0 {
			logDiag(stderr, *quiet, "embedded allowed_signers_raw inside --lean JSON is forbidden; pass --allowed-signers or --repo + --base")
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "lean",
				Status: oath.StatusPolicyViolation,
				Reason: oath.ReasonPolicyViolation,
			})
		}
		// NEW-P0-02: Unconditionally reject caller-supplied challenge_auth.now inside untrusted
		// --lean JSON so expired/not-yet-valid keys cannot be backdated past valid-before/valid-after.
		if !auditSpec.ChallengeAuth.Now.IsZero() {
			logDiag(stderr, *quiet, "embedded challenge_auth.now inside --lean JSON is forbidden; verifier wall clock is enforced")
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "lean",
				Status: oath.StatusPolicyViolation,
				Reason: oath.ReasonPolicyViolation,
			})
		}
		auditSpec.ChallengeAuth.Now = time.Now().UTC()
		// P0-12: Reject weakened/non-default policy inside untrusted --lean JSON and unconditionally
		// enforce strict default Lean policy.
		if err := rejectUntrustedLeanPolicy(raw, auditSpec.Policy); err != nil {
			st, rc, retry := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonPolicyViolation)
			logDiag(stderr, *quiet, "untrusted embedded Lean policy rejected: %v", err)
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:     "formal",
				Action:    "lean",
				Status:    st,
				Reason:    rc,
				Retryable: retry,
			})
		}
		auditSpec.Policy = strictDefaultLeanPolicy()

		// P0-12: Always load allowed_signers from an explicit external file or protected base B.
		var trustedSignersRaw []byte
		switch {
		case strings.TrimSpace(*signersPath) != "":
			if strings.TrimSpace(*repoDir) != "" && isPathInsideDir(*signersPath, *repoDir) {
				logDiag(stderr, *quiet, "--allowed-signers must not reside inside candidate repository %q", *repoDir)
				return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
					Scope:  "formal",
					Action: "lean",
					Status: oath.StatusPolicyViolation,
					Reason: oath.ReasonPolicyViolation,
				})
			}
			sigRaw, readErr := readFileBounded(*signersPath, maxInputFileBytes)
			if readErr != nil {
				logDiag(stderr, *quiet, "read --allowed-signers %q: %v", *signersPath, readErr)
				return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
					Scope:  "formal",
					Action: "lean",
					Status: oath.StatusInconclusive,
					Reason: oath.ReasonInvalidSignatureOrSchema,
				})
			}
			trustedSignersRaw = sigRaw
		case strings.TrimSpace(*repoDir) != "" && strings.TrimSpace(*baseRev) != "":
			ctx := context.Background()
			gp, gpErr := gitplumb.New(*repoDir)
			if gpErr != nil {
				logDiag(stderr, *quiet, "open repo %q: %v", *repoDir, gpErr)
				return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
					Scope:     "formal",
					Action:    "lean",
					Status:    oath.StatusInconclusive,
					Reason:    oath.ReasonInfraFault,
					Retryable: true,
				})
			}
			baseOID, revErr := gp.RevParse(ctx, *baseRev)
			if revErr != nil {
				logDiag(stderr, *quiet, "resolve protected base %q: %v", *baseRev, revErr)
				return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
					Scope:  "formal",
					Action: "lean",
					Status: oath.StatusInconclusive,
					Reason: oath.ReasonBaselineUnavailable,
				})
			}
			loaded, loadErr := loadAllowedSigners(ctx, gp, baseOID, "", oath.ModeEnforced)
			if loadErr != nil {
				st, rc, retry := gateErrDetails(loadErr, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
				logDiag(stderr, *quiet, "load allowed_signers from protected base %s: %v", baseOID, loadErr)
				return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
					Scope:     "formal",
					Action:    "lean",
					Status:    st,
					Reason:    rc,
					Retryable: retry,
				})
			}
			trustedSignersRaw = formatAllowedSignersLines(loaded)
		default:
			logDiag(stderr, *quiet, "oath formal --lean requires --allowed-signers or --repo + --base for trusted signers")
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "lean",
				Status: oath.StatusPolicyViolation,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		if len(bytes.TrimSpace(trustedSignersRaw)) == 0 {
			logDiag(stderr, *quiet, "loaded trusted allowed_signers is empty")
			return emitFormalResult(*jsonOut, *quiet, stdout, stderr, formalSummary{
				Scope:  "formal",
				Action: "lean",
				Status: oath.StatusPolicyViolation,
				Reason: oath.ReasonBaselineUnavailable,
			})
		}
		auditSpec.ChallengeAuth.AllowedSignersRaw = trustedSignersRaw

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
			// P1-13: Do not report unreplayed proofs (e.g. Z3/Verus/Bitwuzla) as eligible
			// unless caller explicitly passes --require-replay=false for advisory inspection.
			if *requireReplay && res.ReplayStatus != "replayed" {
				sum.Status = oath.StatusInconclusive
				sum.Reason = oath.ReasonIncompleteExecution
				logDiag(stderr, *quiet, "SMT UNSAT proof replay_status=%q is not replayed (pass --require-replay=false for advisory inspection)", res.ReplayStatus)
			} else {
				sum.Status = oath.StatusEligible
				sum.Reason = oath.SafeReasonCode(res.ReasonCode)
			}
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
		res, err := smt.EvaluateSATModel(*smtSatFormula, model, satPremises, *smtSatStatus)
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

func strictDefaultLeanPolicy() lean.LeanPolicy {
	return lean.LeanPolicy{
		MinToolchainVersion:   lean.MinLeanVersion,
		PermittedAxioms:       lean.DefaultPermittedAxioms(),
		AllowPartialInClosure: false,
		AllowOpaqueInClosure:  false,
		AllowUnsafeInClosure:  false,
		RequirePersonalSig:    true,
	}
}

// rejectUntrustedLeanPolicy rejects any embedded policy in untrusted --lean JSON that
// weakens or diverges from strictDefaultLeanPolicy (P0-12).
func rejectUntrustedLeanPolicy(raw []byte, p lean.LeanPolicy) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil
	}
	polRaw, hasPol := top["policy"]
	if !hasPol || len(bytes.TrimSpace(polRaw)) == 0 || bytes.Equal(bytes.TrimSpace(polRaw), []byte("null")) {
		return nil
	}
	var polFields map[string]json.RawMessage
	if err := json.Unmarshal(polRaw, &polFields); err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid embedded policy object", false, err)
	}
	if reqRaw, ok := polFields["require_personal_sig"]; ok {
		var reqSig bool
		if err := json.Unmarshal(reqRaw, &reqSig); err == nil && !reqSig {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "embedded policy must not disable require_personal_sig", false, nil)
		}
	}
	if p.AllowPartialInClosure || p.AllowOpaqueInClosure || p.AllowUnsafeInClosure {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "embedded policy must not allow partial/opaque/unsafe in theorem closure", false, nil)
	}
	if len(p.PermittedAttributes) > 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "embedded policy must not permit restricted compiler attributes", false, nil)
	}
	if len(p.PermittedTacticAssumptions) > 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "embedded policy must not permit tactic assumptions", false, nil)
	}
	allowed := make(map[string]bool)
	for _, ax := range lean.DefaultPermittedAxioms() {
		allowed[ax] = true
	}
	for _, ax := range p.PermittedAxioms {
		if !allowed[ax] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("embedded policy must not permit non-default axiom %q", ax), false, nil)
		}
	}
	if strings.TrimSpace(p.MinToolchainVersion) != "" && strings.TrimSpace(p.MinToolchainVersion) != lean.MinLeanVersion {
		minVer, err := lean.ParseLeanVersion(lean.MinLeanVersion)
		if err == nil {
			gotVer, gErr := lean.ParseLeanVersion(p.MinToolchainVersion)
			if gErr != nil || gotVer.Major < minVer.Major ||
				(gotVer.Major == minVer.Major && gotVer.Minor < minVer.Minor) ||
				(gotVer.Major == minVer.Major && gotVer.Minor == minVer.Minor && gotVer.Patch < minVer.Patch) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
					fmt.Sprintf("embedded policy min_toolchain_version %q weakens %s", p.MinToolchainVersion, lean.MinLeanVersion), false, nil)
			}
		}
	}
	return nil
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
