package smt

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func baseUNSAT(solver, format, checker, output string) UNSATProofEvidence {
	orig := []byte("(assert (and p (not p)))")
	recon := []byte("(assert (and p (not p)))")
	query := []byte("(check-sat)")
	proof := []byte("(step t1 (cl) :rule false)")
	transcript := []byte("unsat\n" + output + "\n")
	return UNSATProofEvidence{
		Solver:                     solver,
		SolverStatus:               "unsat",
		SolverVersion:              "1.5.0",
		SolverDigest:               sha256Hex([]byte(solver)),
		ProofFormat:                format,
		ProofBytes:                 proof,
		ProofDigest:                sha256Hex(proof),
		Checker:                    checker,
		CheckerVersion:             "1.0.0",
		CheckerDigest:              sha256Hex([]byte(checker)),
		CheckerExitCode:            0,
		CheckerOutput:              output,
		HoleCount:                  0,
		TrustStepCount:             0,
		OriginalFormulaBytes:       orig,
		OriginalFormulaDigest:      sha256Hex(orig),
		ReconstructedFormulaBytes:  recon,
		ReconstructedFormulaDigest: sha256Hex(recon),
		QueryBytes:                 query,
		QueryDigest:                sha256Hex(query),
		TranscriptBytes:            transcript,
		TranscriptDigest:           sha256Hex(transcript),
	}
}

func TestVerifyUNSAT_AletheCarcara(t *testing.T) {
	for _, solver := range []string{SolverCVC5, SolverVeriT} {
		ev := baseUNSAT(solver, ProofFormatAlethe, CheckerCarcara, "valid")
		res, err := VerifyUNSAT(ev)
		if err != nil {
			t.Fatalf("%s alethe+carcara failed: %v", solver, err)
		}
		if res.ReplayStatus != "replayed" || res.DomainVerdict != oath.VerdictPass {
			t.Fatalf("expected replayed pass, got %+v", res)
		}
	}

	// Reject holes.
	withHole := baseUNSAT(SolverCVC5, ProofFormatAlethe, CheckerCarcara, "valid")
	withHole.HoleCount = 1
	if res, err := VerifyUNSAT(withHole); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected hole rejection, got res=%+v err=%v", res, err)
	}

	// Reject trust steps when disallowed.
	withTrust := baseUNSAT(SolverCVC5, ProofFormatAlethe, CheckerCarcara, "valid")
	withTrust.TrustStepCount = 2
	if res, err := VerifyUNSAT(withTrust); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected trust step rejection, got res=%+v err=%v", res, err)
	}

	// Allow trust steps only when explicitly permitted.
	withTrust.AllowTrustSteps = true
	if res, err := VerifyUNSAT(withTrust); err != nil || res.ReplayStatus != "replayed" {
		t.Fatalf("expected explicitly permitted trust step pass, got res=%+v err=%v", res, err)
	}
}

func TestVerifyUNSAT_CPCEthos(t *testing.T) {
	// Explicit "correct" passes.
	ok := baseUNSAT(SolverCVC5, ProofFormatCPC, CheckerEthos, "correct")
	res, err := VerifyUNSAT(ok)
	if err != nil || res.ReplayStatus != "replayed" {
		t.Fatalf("expected CPC+Ethos correct to replay, got res=%+v err=%v", res, err)
	}

	// "incomplete" with exit code 0 MUST BE STRICTLY REJECTED (R29).
	incomplete := baseUNSAT(SolverCVC5, ProofFormatCPC, CheckerEthos, "incomplete")
	incomplete.CheckerExitCode = 0
	if res, err := VerifyUNSAT(incomplete); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected Ethos incomplete (exit 0) to be rejected, got res=%+v err=%v", res, err)
	}

	// --safe-mode offered as substitute for proof completeness MUST be rejected.
	safe := baseUNSAT(SolverCVC5, ProofFormatCPC, CheckerEthos, "correct")
	safe.SafeModeOnly = true
	if res, err := VerifyUNSAT(safe); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected --safe-mode rejection, got res=%+v err=%v", res, err)
	}
}

func TestVerifyUNSAT_RejectsWrongCheckerPairing(t *testing.T) {
	// Carcara on CPC.
	cpcCarcara := baseUNSAT(SolverCVC5, ProofFormatCPC, CheckerCarcara, "valid")
	if res, err := VerifyUNSAT(cpcCarcara); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected Carcara on CPC rejection, got res=%+v err=%v", res, err)
	}
	// Ethos on Alethe.
	aletheEthos := baseUNSAT(SolverCVC5, ProofFormatAlethe, CheckerEthos, "correct")
	if res, err := VerifyUNSAT(aletheEthos); err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected Ethos on Alethe rejection, got res=%+v err=%v", res, err)
	}
}

func TestVerifyUNSAT_Z3VerusBitwuzlaUnreplayed(t *testing.T) {
	for _, solver := range []string{SolverZ3, SolverBitwuzla} {
		ev := baseUNSAT(solver, ProofFormatNone, "", "")
		ev.ProofBytes = nil
		ev.ProofDigest = ""
		ev.CheckerDigest = ""
		res, err := VerifyUNSAT(ev)
		if err != nil {
			t.Fatalf("%s unreplayed error: %v", solver, err)
		}
		if res.ReplayStatus != "unreplayed" {
			t.Fatalf("%s without independent proof MUST be unreplayed, got %q", solver, res.ReplayStatus)
		}
	}

	// Verus clean with broadcasts recorded -> unreplayed (never falsely replayed).
	verusClean := baseUNSAT(SolverVerus, ProofFormatNone, "", "")
	verusClean.ProofBytes = nil
	verusClean.ProofDigest = ""
	verusClean.CheckerDigest = ""
	verusClean.Verus = &VerusAudit{
		BroadcastLemmas:        []string{"lemma_b", "lemma_a"},
		ExternalBodies:         []string{"trusted_crypto_ffi"},
		ApprovedExternalBodies: []string{"trusted_crypto_ffi"},
	}
	res, err := VerifyUNSAT(verusClean)
	if err != nil {
		t.Fatalf("verus clean failed: %v", err)
	}
	if res.ReplayStatus != "unreplayed" {
		t.Fatalf("verus without independent proof must be unreplayed, got %q", res.ReplayStatus)
	}
	if res.VerusSummary == nil || len(res.VerusSummary.BroadcastLemmas) != 2 || res.VerusSummary.Blocked {
		t.Fatalf("unexpected verus summary: %+v", res.VerusSummary)
	}

	// Verus with unapproved assume / admit / external_body -> blocked!
	for _, tc := range []struct {
		name  string
		audit VerusAudit
	}{
		{"assume", VerusAudit{Assumes: []string{"fn_foo::assume_1"}}},
		{"admit", VerusAudit{Admits: []string{"lemma_bar::admit"}}},
		{"unapproved_external_body", VerusAudit{ExternalBodies: []string{"evil_ext"}}},
	} {
		t.Run("verus_"+tc.name, func(t *testing.T) {
			ev := baseUNSAT(SolverVerus, ProofFormatNone, "", "")
			ev.ProofBytes = nil
			ev.ProofDigest = ""
			ev.CheckerDigest = ""
			ev.Verus = &tc.audit
			res, err := VerifyUNSAT(ev)
			if err == nil || res.ReplayStatus == "replayed" || !res.VerusSummary.Blocked {
				t.Fatalf("expected Verus %s to be blocked, got res=%+v err=%v", tc.name, res, err)
			}
		})
	}
}

func TestVerifyUNSAT_DigestTamperingRejected(t *testing.T) {
	ev := baseUNSAT(SolverCVC5, ProofFormatCPC, CheckerEthos, "correct")
	ev.OriginalFormulaBytes = []byte("(assert false) ; tampered")
	if _, err := VerifyUNSAT(ev); err == nil {
		t.Fatal("expected tampered original formula bytes to be rejected")
	}

	ev = baseUNSAT(SolverCVC5, ProofFormatCPC, CheckerEthos, "correct")
	ev.ProofBytes = []byte("(tampered proof)")
	if _, err := VerifyUNSAT(ev); err == nil {
		t.Fatal("expected tampered proof bytes to be rejected")
	}
}

func TestEvaluateSATModel_BoolAndQFLIA(t *testing.T) {
	bigA, _ := new(big.Int).SetString("100000000000000000000000000000", 10)
	bigB, _ := new(big.Int).SetString("100000000000000000000000000001", 10)

	model := map[string]Value{
		"p":    BoolVal(true),
		"q":    BoolVal(false),
		"x":    IntVal(-7),
		"y":    IntVal(3),
		"z":    IntVal(5),
		"bigA": BigIntVal(bigA),
		"bigB": BigIntVal(bigB),
	}
	premises := []string{
		"; SMT-LIB 2.7 Euclidean div/mod: -7 = 3 * (-3) + 2\n(= (div x y) (- 3))",
		"(= (mod x y) 2)",
		"(= (abs x) 7)",
		"(distinct x y z)",
		"(<= x y z)",
		"(< bigA bigB)",
	}
	formula := `(let ((s (+ (* 2 y) z)))
		(and
			(= s 11)
			(xor p q)
			(=> p (not q) (not false))
			(= (ite (or q (= x (- 7))) (+ s 1) 0) 12)
			(= (- 10 3 2) 5)))`

	res, err := EvaluateSATModel(formula, model, premises, "sat")
	if err != nil {
		t.Fatalf("EvaluateSATModel failed: %v", err)
	}
	if res.ReplayStatus != "replayed" || res.DomainVerdict != oath.VerdictPass || !res.FormulaResult {
		t.Fatalf("unexpected SAT result: %+v", res)
	}
	if res.SubstitutesForUNSAT {
		t.Fatal("SAT model evaluation must never substitute for UNSAT proof")
	}
	if res.PremisesChecked != len(premises) {
		t.Fatalf("expected %d premises checked, got %d", len(premises), res.PremisesChecked)
	}
}

func TestEvaluateSATModel_EuclideanNegativeDivisor(t *testing.T) {
	// Per SMT-LIB 2.7: -7 = (-3) * 3 + 2, so div(-7, -3) = 3 and mod(-7, -3) = 2 (0 <= r < |-3|).
	model := map[string]Value{
		"a": IntVal(-7),
		"b": IntVal(-3),
	}
	res, err := EvaluateSATModel("(and (= (div a b) 3) (= (mod a b) 2))", model, nil, "sat")
	if err != nil || res.ReplayStatus != "replayed" {
		t.Fatalf("expected Euclidean negative divisor match, got res=%+v err=%v", res, err)
	}
}

func TestEvaluateSATModel_RejectsUnknownUnboundAndFalsified(t *testing.T) {
	model := map[string]Value{"p": BoolVal(true), "x": IntVal(1)}

	// Strictly reject solverStatus == "unknown" + get-model per SMT-LIB 2.7 (R29).
	res, err := EvaluateSATModel("p", model, nil, "unknown")
	if err == nil || res.ReplayStatus == "replayed" || res.DomainVerdict != oath.VerdictUnknown {
		t.Fatalf("expected unknown+get-model rejection, got res=%+v err=%v", res, err)
	}

	// Reject unbound variable even inside short-circuited (and false missing_var).
	res, err = EvaluateSATModel("(and false missing_var)", model, nil, "sat")
	if err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected unbound var inside short-circuited AND to fail, got res=%+v err=%v", res, err)
	}
	if len(res.UnboundVars) != 1 || res.UnboundVars[0] != "missing_var" {
		t.Fatalf("expected missing_var in UnboundVars, got %v", res.UnboundVars)
	}

	// Reject falsified premise.
	res, err = EvaluateSATModel("p", model, []string{"(> x 10)"}, "sat")
	if err == nil || res.ReplayStatus == "replayed" || len(res.FailedPremises) != 1 {
		t.Fatalf("expected falsified premise rejection, got res=%+v err=%v", res, err)
	}

	// Reject false formula.
	res, err = EvaluateSATModel("(not p)", model, nil, "sat")
	if err == nil || res.ReplayStatus == "replayed" || res.FormulaResult {
		t.Fatalf("expected false formula rejection, got res=%+v err=%v", res, err)
	}

	// Reject division by zero.
	if _, err := EvaluateSATModel("(= (div x 0) 0)", model, nil, "sat"); err == nil {
		t.Fatal("expected division by zero error")
	}

	// Reject right-assoc implication mistake: (=> false false false) == (=> false (=> false false)) == true,
	// whereas (=> true true false) == false!
	res, err = EvaluateSATModel("(=> true true false)", nil, nil, "sat")
	if err == nil || res.ReplayStatus == "replayed" {
		t.Fatalf("expected (=> true true false) to be false, got res=%+v err=%v", res, err)
	}
}

func TestVerifyBounded(t *testing.T) {
	base := BoundedEvidence{
		Scope:          "protocol/handoff",
		UnwindBound:    oath.Counter(16),
		ActualBound:    oath.Counter(16),
		Seed:           "seed-42",
		ResourceLimits: "cpu=4,mem=8GiB,timeout=60s",
		Platform:       "linux/amd64",
		ImageDigest:    sha256Hex([]byte("cbmc-image")),
		SolverStatus:   "unsat",
		Complete:       true,
	}
	if err := VerifyBounded(base, oath.Counter(16)); err != nil {
		t.Fatalf("expected bounded check to pass, got %v", err)
	}

	// Insufficient bound -> strictly rejected with ReasonAssuranceDowngrade.
	short := base
	short.ActualBound = oath.Counter(8)
	err := VerifyBounded(short, oath.Counter(16))
	if err == nil {
		t.Fatal("expected insufficient bound rejection")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAssuranceDowngrade {
		t.Fatalf("expected ReasonAssuranceDowngrade, got %v", err)
	}

	// Insufficient unwind_bound.
	shortUnwind := base
	shortUnwind.UnwindBound = oath.Counter(4)
	if err := VerifyBounded(shortUnwind, oath.Counter(16)); err == nil {
		t.Fatal("expected insufficient unwind_bound rejection")
	}

	// Timeout.
	timedOut := base
	timedOut.TimedOut = true
	if err := VerifyBounded(timedOut, oath.Counter(16)); err == nil {
		t.Fatal("expected timeout rejection")
	}

	// Unknown.
	unk := base
	unk.SolverStatus = "unknown"
	if err := VerifyBounded(unk, oath.Counter(16)); err == nil {
		t.Fatal("expected unknown status rejection")
	}

	// Rejected proof.
	rej := base
	rej.ProofRejected = true
	if err := VerifyBounded(rej, oath.Counter(16)); err == nil {
		t.Fatal("expected ProofRejected rejection")
	}
}
