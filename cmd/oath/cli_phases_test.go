package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/formal/lean"
	"github.com/Code000-211/oath/internal/formal/smt"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
)

func writeEd25519KeyPEM(t *testing.T, path string, priv any) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal PKCS8 private key: %v", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	writeFile(t, path, block)
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod key %s: %v", path, err)
	}
}

func sha256HexStr(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestEndToEndB2AttestGatePublishAtomicPush(t *testing.T) {
	repoDir := t.TempDir()
	extDir := t.TempDir()
	bareRemote := filepath.Join(extDir, "remote.git")
	runGitCmd(t, repoDir, "init", "-b", "main")
	runGitCmd(t, extDir, "init", "--bare", "-b", "main", bareRemote)

	verPubLine := ""
	_, verPriv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("generate verifier key: %v", err)
	}
	verPubLine = pubLine
	_, verKeyID, err := receipt.ParseOpenSSHPublicKey(verPubLine)
	if err != nil {
		t.Fatalf("parse verifier pubkey: %v", err)
	}
	verKeyPath := filepath.Join(extDir, "verifier.pem")
	writeEd25519KeyPEM(t, verKeyPath, verPriv)

	_, pubPriv, pubPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("generate publisher key: %v", err)
	}
	_, pubKeyID, err := receipt.ParseOpenSSHPublicKey(pubPubLine)
	if err != nil {
		t.Fatalf("parse publisher pubkey: %v", err)
	}
	pubKeyPath := filepath.Join(extDir, "publisher.pem")
	writeEd25519KeyPEM(t, pubKeyPath, pubPriv)

	signersRaw := []byte(
		"verifier@example.com,role=verifier " + verPubLine + "\n" +
			"publisher@example.com,role=publisher " + pubPubLine + "\n",
	)

	pol := oath.Policy{
		SchemaVersion:     oath.SchemaVersionPolicy,
		ProjectID:         "e2e-b2-proj",
		TargetRef:         "refs/heads/main",
		Mode:              oath.ModeEnforced,
		TrustEpoch:        1,
		Salt:              "e2e-salt-b2-001",
		SpecRootPrefixes:  []string{".oath/spec-chain", ".oath/policy.json", ".oath/allowed_signers", ".oath/revocations"},
		EvidencePrefixes:  []string{".oath/evidence", ".oath/receipts", ".oath/audit"},
		DefaultProfile:    "go-core",
		RequiredProfiles:  []string{"go-core"},
		RequiredVerifiers: []string{"gotest-tier2"},
		HardFloors: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
			FreshnessRequired:    true,
		},
		DefaultNewCaseFloor: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
			FreshnessRequired:    true,
		},
		RequiredReviewQuorum: 1,
		RequirePersonalSig:   true,
		MaxInfraRetries:      1,
		GlobalWorkerBudget:   4,
	}
	polBytes, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		t.Fatalf("marshal policy: %v", err)
	}
	oraclesBytes, err := json.MarshalIndent([]oath.OracleControl{
		{
			OracleID:             "orc-e2e-1",
			GoodWitnessPassed:    true,
			BadVariantPassed:     false,
			BadVariantFailReason: "assertion_failed",
			ExpectedFailReason:   "assertion_failed",
			PremisesSatisfiable:  true,
		},
	}, "", "  ")
	if err != nil {
		t.Fatalf("marshal oracles: %v", err)
	}

	writeFile(t, filepath.Join(repoDir, ".oath", "policy.json"), polBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "allowed_signers"), signersRaw)
	writeFile(t, filepath.Join(repoDir, ".oath", "oracles.json"), oraclesBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "spec-chain", "core.md"), []byte("# Core Spec\nAdd returns a + b.\n"))
	writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/e2e\n\ngo 1.21\n"))
	writeFile(t, filepath.Join(repoDir, "calc.go"), []byte("package e2e\n\nfunc Add(a, b int) int { return a + b }\n"))
	writeFile(t, filepath.Join(repoDir, "calc_test.go"), []byte("package e2e\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 { t.Fatal(\"bad\") }\n}\n"))

	runGitCmd(t, repoDir, "add", ".")
	runGitCmd(t, repoDir, "commit", "-m", "base B")
	baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// Seed bare remote with B.
	runGitCmd(t, repoDir, "push", bareRemote, "main:refs/heads/main")

	// Create candidate commit C on branch cand with sole parent B.
	runGitCmd(t, repoDir, "checkout", "-b", "cand")
	writeFile(t, filepath.Join(repoDir, "calc.go"), []byte("package e2e\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n"))
	runGitCmd(t, repoDir, "add", "calc.go")
	runGitCmd(t, repoDir, "commit", "-m", "candidate C")
	candOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// P2-04: Leading '-' positional package arg must be rejected with exit 5.
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", candOID,
			"--key", verKeyPath, "--", "-exec=evil",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("expected exit 5 for leading '-' package arg, got %d (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Status != oath.StatusPolicyViolation || sum.Reason != oath.ReasonPolicyViolation {
			t.Fatalf("unexpected P2-04 summary: %+v", sum)
		}
	}

	invPath := filepath.Join(extDir, "inventory.json")
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "go-core",
		Platform:      defaultPlatform(),
		Cases: []oath.InventoryCase{
			{
				ID:      "example.com/e2e/TestAdd",
				Suite:   "example.com/e2e",
				Leaf:    "TestAdd",
				Purpose: "contract",
				Profile: "go-core",
				Commitment: oath.AssuranceDimensions{
					MinIsolationTier:     oath.Tier2,
					RequireVerifiedTier2: true,
					OracleIndependence:   "protected_blackbox",
					EvidenceKind:         "go_test_json",
					CoverageMode:         "enumerated",
					MinBound:             1,
					FreshnessRequired:    true,
				},
			},
		},
	}
	invRaw, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		t.Fatalf("marshal inventory: %v", err)
	}
	writeFile(t, invPath, invRaw)

	// Step 1: Run `git oath attest --json` inside the REAL bwrap Tier-2 sandbox.
	outcomesDir := filepath.Join(extDir, "outcomes")
	if err := os.MkdirAll(outcomesDir, 0o755); err != nil {
		t.Fatalf("mkdir outcomes: %v", err)
	}
	envPath := filepath.Join(outcomesDir, "outcome.json")
	var attOut, attErr bytes.Buffer
	attCode := run([]string{
		"attest", "--json",
		"--repo", repoDir,
		"--base", baseOID,
		"--candidate", candOID,
		"--key", verKeyPath,
		"--key-id", verKeyID,
		"--verifier-id", "gotest-tier2",
		"--profile", "go-core",
		"--purpose", "contract",
		"--inventory", invPath,
		"--out", envPath,
		"--no-cache",
		"--", ".",
	}, nil, &attOut, &attErr)
	if attCode != int(oath.ExitSuccess) {
		t.Fatalf("attest failed: exit=%d stdout=%s stderr=%s", attCode, attOut.String(), attErr.String())
	}
	var attSum attestSummary
	mustDecodeSingleJSON(t, attOut.Bytes(), &attSum)
	if attSum.Status != oath.StatusEligible {
		t.Fatalf("attest status=%s reason=%s (want eligible)", attSum.Status, attSum.Reason)
	}
	if attSum.ActualIsolationTier != oath.Tier2 {
		t.Fatalf("attest isolation tier=%d (want tier2=%d)", attSum.ActualIsolationTier, oath.Tier2)
	}
	if attSum.DomainVerdict != oath.VerdictPass || !attSum.Complete {
		t.Fatalf("attest verdict=%s complete=%v (want pass/true)", attSum.DomainVerdict, attSum.Complete)
	}

	// Step 2: Feed emitted DSSE envelope directly into `git oath gate --mode B2 --json`.
	assignPath := filepath.Join(extDir, "assignments.json")
	assignStore, err := review.NewStore(assignPath)
	if err != nil {
		t.Fatalf("review.NewStore: %v", err)
	}
	assignSnap := assignStore.Snapshot("snap-empty", nil)
	assignRaw, err := json.MarshalIndent(assignSnap, "", "  ")
	if err != nil {
		t.Fatalf("marshal assignment snapshot: %v", err)
	}
	writeFile(t, assignPath, assignRaw)

	receiptPath := filepath.Join(extDir, "receipt.json")
	var gateOut, gateErr bytes.Buffer
	gateCode := run([]string{
		"gate", "--mode", "B2", "--json",
		"--repo", repoDir,
		"--ref", "refs/heads/main",
		"--base", baseOID,
		"--candidate", candOID,
		"--inventory", invPath,
		"--assignments", assignPath,
		"--outcomes-dir", outcomesDir,
		"--out-receipt", receiptPath,
		"--receipt-key", pubKeyPath,
		"--receipt-key-id", pubKeyID,
	}, nil, &gateOut, &gateErr)
	if gateCode != int(oath.ExitSuccess) {
		t.Fatalf("gate B2 failed: exit=%d stdout=%s stderr=%s", gateCode, gateOut.String(), gateErr.String())
	}
	var gateSum oath.CLISummary
	mustDecodeSingleJSON(t, gateOut.Bytes(), &gateSum)
	if gateSum.Status != oath.StatusEligible {
		t.Fatalf("gate B2 status=%s reason=%s (want eligible)", gateSum.Status, gateSum.Reason)
	}

	// Reject non-refs/heads/* --ledger-ref and invalid refs/heads/foo..bar BEFORE burning binding.
	storePath := filepath.Join(extDir, "bindings.json")
	for _, badLedger := range []string{"refs/oath/ledger", "refs/heads/foo..bar"} {
		var pubOut, pubErr bytes.Buffer
		badCode := run([]string{
			"publish", "--json",
			"--repo", repoDir,
			"--receipt", receiptPath,
			"--binding-store", storePath,
			"--atomic-push",
			"--remote", bareRemote,
			"--ledger-ref", badLedger,
		}, nil, &pubOut, &pubErr)
		if badCode != int(oath.ExitPolicyViolation) {
			t.Fatalf("expected exit 5 for bad --ledger-ref %q, got %d (stdout=%s stderr=%s)", badLedger, badCode, pubOut.String(), pubErr.String())
		}
		var badSum publishSummary
		mustDecodeSingleJSON(t, pubOut.Bytes(), &badSum)
		if badSum.BindingCreated {
			t.Fatalf("bad --ledger-ref %q must NOT burn a binding slot", badLedger)
		}
	}

	// Step 3: Feed receipt.json directly into `git oath publish --json --atomic-push --remote <bare-remote>`.
	var pubOut, pubErr bytes.Buffer
	pubCode := run([]string{
		"publish", "--json",
		"--repo", repoDir,
		"--receipt", receiptPath,
		"--binding-store", storePath,
		"--atomic-push",
		"--remote", bareRemote,
	}, nil, &pubOut, &pubErr)
	if pubCode != int(oath.ExitSuccess) {
		t.Fatalf("publish --atomic-push failed: exit=%d stdout=%s stderr=%s", pubCode, pubOut.String(), pubErr.String())
	}
	var pubSum publishSummary
	mustDecodeSingleJSON(t, pubOut.Bytes(), &pubSum)
	if pubSum.Status != oath.StatusLanded || !pubSum.Landed || !pubSum.AtomicPush || !pubSum.BindingCreated {
		t.Fatalf("unexpected publish summary: %+v", pubSum)
	}

	remoteHead := runGitCmd(t, extDir, "--git-dir", bareRemote, "rev-parse", "refs/heads/main")
	if remoteHead != candOID {
		t.Fatalf("bare remote refs/heads/main = %s, want exact candidate C %s", remoteHead, candOID)
	}
}

func TestCLIAttemptCaptureAndRebuild(t *testing.T) {
	repoDir := t.TempDir()
	extDir := t.TempDir()
	runGitCmd(t, repoDir, "init", "-b", "main")
	writeFile(t, filepath.Join(repoDir, "a.txt"), []byte("hello\n"))
	runGitCmd(t, repoDir, "add", ".")
	runGitCmd(t, repoDir, "commit", "-m", "init")
	baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// Dirty working tree modification + untracked file.
	writeFile(t, filepath.Join(repoDir, "a.txt"), []byte("hello modified\n"))
	writeFile(t, filepath.Join(repoDir, "b.txt"), []byte("new file\n"))

	idxPath := filepath.Join(extDir, "attempt-index.json")

	// Capture.
	var capOut, capErr bytes.Buffer
	capCode := run([]string{
		"attempt", "--json", "--repo", repoDir, "--base", baseOID,
		"--workspace", "ws-1", "--index", idxPath,
	}, nil, &capOut, &capErr)
	if capCode != int(oath.ExitSuccess) {
		t.Fatalf("attempt capture failed: exit=%d stdout=%s stderr=%s", capCode, capOut.String(), capErr.String())
	}
	var capSum attemptSummary
	mustDecodeSingleJSON(t, capOut.Bytes(), &capSum)
	if capSum.Status != oath.StatusEligible || capSum.Checkpoint == nil || capSum.Checkpoint.CommitOID == "" {
		t.Fatalf("unexpected capture summary: %+v", capSum)
	}
	capturedOID := capSum.Checkpoint.CommitOID

	// Delete the derived index completely.
	if err := os.Remove(idxPath); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove index: %v", err)
	}

	// Rebuild from Git refs.
	var rebOut, rebErr bytes.Buffer
	rebCode := run([]string{
		"attempt", "--json", "--repo", repoDir, "--index", idxPath, "--rebuild",
	}, nil, &rebOut, &rebErr)
	if rebCode != int(oath.ExitSuccess) {
		t.Fatalf("attempt rebuild failed: exit=%d stdout=%s stderr=%s", rebCode, rebOut.String(), rebErr.String())
	}
	var rebSum attemptSummary
	mustDecodeSingleJSON(t, rebOut.Bytes(), &rebSum)
	if rebSum.Status != oath.StatusEligible || rebSum.RebuiltCount < 1 {
		t.Fatalf("unexpected rebuild summary: %+v", rebSum)
	}

	// List checkpoints from refs.
	var lstOut, lstErr bytes.Buffer
	lstCode := run([]string{
		"attempt", "--json", "--repo", repoDir, "--workspace", "ws-1", "--list",
	}, nil, &lstOut, &lstErr)
	if lstCode != int(oath.ExitSuccess) {
		t.Fatalf("attempt list failed: exit=%d stdout=%s stderr=%s", lstCode, lstOut.String(), lstErr.String())
	}
	var lstSum attemptSummary
	mustDecodeSingleJSON(t, lstOut.Bytes(), &lstSum)
	found := false
	for _, rec := range lstSum.Checkpoints {
		if rec.CommitOID == capturedOID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("captured checkpoint %s not found in list: %+v", capturedOID, lstSum.Checkpoints)
	}
}

func TestCLIFormalSubcommands(t *testing.T) {
	extDir := t.TempDir()

	// Helper to build a Lean AuditSpec (clean or with sorryAx).
	_, humanPriv, humanPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("generate human key: %v", err)
	}
	signersRaw := []byte("alice@example.com,role=maintainer " + humanPubLine + "\n")
	signersPath := filepath.Join(extDir, "allowed_signers")
	writeFile(t, signersPath, signersRaw)

	challengeBytes := []byte("challenge-payload-v1")
	challengeDigest := sha256HexStr(challengeBytes)
	sigPEM, err := receipt.SignSSHSIG(humanPriv, oath.SSHSIGNamespaceApproval, []byte(challengeDigest))
	if err != nil {
		t.Fatalf("sign challenge SSHSIG: %v", err)
	}

	specDigest := sha256HexStr([]byte("spec-v1"))
	lcTranscript := []byte("leanchecker-ok")
	makeLeanSpec := func(axioms []string) lean.AuditSpec {
		return lean.AuditSpec{
			SchemaVersion:    lean.SchemaVersionAuditSpec,
			ProjectID:        "lean-proj",
			StatementID:      "stmt-1",
			SpecDigest:       specDigest,
			ChallengeDigest:  challengeDigest,
			ToolchainVersion: "4.37.0",
			PinnedImports:    []string{"Mathlib.Data.Nat.Basic"},
			TargetTheorems:   []string{"Demo.mainTheorem"},
			ProofEnvDigest:   sha256HexStr([]byte("env")),
			Policy: lean.LeanPolicy{
				MinToolchainVersion: lean.MinLeanVersion,
				PermittedAxioms:     lean.DefaultPermittedAxioms(),
				RequirePersonalSig:  true,
			},
			ChallengeAuth: lean.ChallengeAuth{
				ChallengeBytes:    challengeBytes,
				SignaturePEM:      sigPEM,
				Namespace:         oath.SSHSIGNamespaceApproval,
				ExpectedPrincipal: "alice@example.com",
			},
			LeanChecker: lean.LeanCheckerEvidence{
				Ran:               true,
				Passed:            true,
				ExitCode:          0,
				Complete:          true,
				BinaryDigest:      sha256HexStr([]byte("leanchecker-bin")),
				EnvironmentDigest: sha256HexStr([]byte("lc-env")),
				TranscriptBytes:   lcTranscript,
				TranscriptDigest:  sha256HexStr(lcTranscript),
			},
			Comparator: lean.ComparatorEvidence{
				Tool:             "comparator",
				Ran:              true,
				Passed:           true,
				SignatureMatched: true,
				SpecDigest:       specDigest,
				ChallengeDigest:  challengeDigest,
				ToolDigest:       sha256HexStr([]byte("comparator-bin")),
				TranscriptDigest: sha256HexStr([]byte("cmp-transcript")),
			},
			Graph: lean.DeclGraph{
				ToolchainVersion: "4.37.0",
				Decls: map[string]lean.DeclNode{
					"Demo.mainTheorem": {
						Name:   "Demo.mainTheorem",
						Kind:   "theorem",
						Axioms: axioms,
					},
				},
			},
			Salt:                   "lean-salt-1",
			ObservableInputsDigest: sha256HexStr([]byte("obs")),
			PolicyDigest:           sha256HexStr([]byte("pol")),
			ObligationRevision:     "rev-1",
			RunID:                  "lean-run-1",
			ShardID:                "shard-0",
			VerifierID:             "lean-verifier",
			VerifierBinaryDigest:   sha256HexStr([]byte("ver-bin")),
			InvocationDigest:       sha256HexStr([]byte("inv")),
			EnvironmentDigest:      sha256HexStr([]byte("env-2")),
			Platform:               "linux/amd64",
			Profile:                "formal-design",
			Purpose:                "theorem",
			Group:                  "grp-lean",
			TrustEpoch:             1,
			TrustDomain:            "ci-tier2",
			ActualIsolationTier:    oath.Tier2,
			ActualIsolationProps: oath.IsolationProperties{
				EphemeralSandbox:       true,
				ReadOnlyInputs:         true,
				PrivateWritableOutputs: true,
				CleanHomeTmp:           true,
				NetworkDenied:          true,
				ResourceLimitsEnforced: true,
				ExternalSupervisor:     true,
			},
		}
	}

	// 1a. Lean clean -> exit 0.
	cleanPath := filepath.Join(extDir, "lean-clean.json")
	cleanRaw, _ := json.Marshal(makeLeanSpec([]string{"propext", "Quot.sound"}))
	writeFile(t, cleanPath, cleanRaw)
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"formal", "--json", "--lean", cleanPath, "--allowed-signers", signersPath}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("lean clean failed: exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
		var sum formalSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Status != oath.StatusEligible || sum.Lean == nil || !sum.Lean.Passed {
			t.Fatalf("unexpected lean clean summary: %+v", sum)
		}
	}

	// 1b. Lean sorryAx -> rejected.
	sorryPath := filepath.Join(extDir, "lean-sorry.json")
	sorryRaw, _ := json.Marshal(makeLeanSpec([]string{"sorryAx"}))
	writeFile(t, sorryPath, sorryRaw)
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"formal", "--json", "--lean", sorryPath, "--allowed-signers", signersPath}, nil, &out, &errBuf)
		if code == int(oath.ExitSuccess) {
			t.Fatalf("expected non-zero exit for sorryAx, got 0 (stdout=%s)", out.String())
		}
		var sum formalSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Lean != nil && sum.Lean.Passed {
			t.Fatalf("expected Lean audit to fail on sorryAx")
		}
	}

	// 2a. SMT UNSAT Ethos "incomplete" (even exit code 0) -> rejected!
	origFormula := []byte("(assert (not (= (+ x 1) (+ 1 x))))\n")
	reconFormula := []byte("(assert (not (= (+ x 1) (+ 1 x))))\n")
	queryBytes := []byte("(check-sat)\n")
	proofBytes := []byte("(proof cpc)\n")
	transcriptBytes := []byte("cvc5 unsat\n")
	makeUNSAT := func(format, checker, output string) smt.UNSATProofEvidence {
		return smt.UNSATProofEvidence{
			Solver:                     smt.SolverCVC5,
			SolverStatus:               "unsat",
			SolverVersion:              "1.2.0",
			SolverDigest:               sha256HexStr([]byte("cvc5")),
			ProofFormat:                format,
			ProofBytes:                 proofBytes,
			ProofDigest:                sha256HexStr(proofBytes),
			Checker:                    checker,
			CheckerVersion:             "1.0.0",
			CheckerDigest:              sha256HexStr([]byte(checker)),
			CheckerExitCode:            0,
			CheckerOutput:              output,
			HoleCount:                  0,
			TrustStepCount:             0,
			OriginalFormulaBytes:       origFormula,
			OriginalFormulaDigest:      sha256HexStr(origFormula),
			ReconstructedFormulaBytes:  reconFormula,
			ReconstructedFormulaDigest: sha256HexStr(reconFormula),
			QueryBytes:                 queryBytes,
			QueryDigest:                sha256HexStr(queryBytes),
			TranscriptBytes:            transcriptBytes,
			TranscriptDigest:           sha256HexStr(transcriptBytes),
		}
	}
	ethosPath := filepath.Join(extDir, "smt-ethos-incomplete.json")
	ethosRaw, _ := json.Marshal(makeUNSAT(smt.ProofFormatCPC, smt.CheckerEthos, "incomplete\n"))
	writeFile(t, ethosPath, ethosRaw)
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"formal", "--json", "--smt-unsat", ethosPath}, nil, &out, &errBuf)
		if code == int(oath.ExitSuccess) {
			t.Fatalf("expected Ethos 'incomplete' to be rejected even on exit 0 (stdout=%s)", out.String())
		}
	}

	// 2b. SMT UNSAT Carcara hole-free valid proof -> exit 0.
	carcaraPath := filepath.Join(extDir, "smt-carcara-ok.json")
	carcaraRaw, _ := json.Marshal(makeUNSAT(smt.ProofFormatAlethe, smt.CheckerCarcara, "valid\n"))
	writeFile(t, carcaraPath, carcaraRaw)
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"formal", "--json", "--smt-unsat", carcaraPath}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("carcara valid proof failed: exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
		var sum formalSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.SMTUNSAT == nil || sum.SMTUNSAT.ReplayStatus != "replayed" {
			t.Fatalf("unexpected carcara summary: %+v", sum)
		}
	}

	// 3. SMT SAT concrete-model eval (pass, fail, unknown rejected).
	modelPath := filepath.Join(extDir, "sat-model.json")
	writeFile(t, modelPath, []byte(`{"x": 42, "ok": true}`))
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"formal", "--json",
			"--smt-sat-formula", "(and (= (+ x 8) 50) ok)",
			"--smt-sat-model", modelPath,
			"--smt-sat-status", "sat",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("SAT eval expected pass: exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
		var sum formalSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.SMTSAT == nil || sum.SMTSAT.SubstitutesForUNSAT {
			t.Fatalf("unexpected SAT summary: %+v", sum)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"formal", "--json",
			"--smt-sat-formula", "(and (= (+ x 8) 50) ok)",
			"--smt-sat-model", modelPath,
			"--smt-sat-status", "unknown",
		}, nil, &out, &errBuf)
		if code == int(oath.ExitSuccess) {
			t.Fatalf("expected solver status=unknown to be rejected (stdout=%s)", out.String())
		}
	}

	// 4. Deterministic roundtrip query generation (+ bare claim rejected).
	rtPath := filepath.Join(extDir, "roundtrip.json")
	rtIn := spec.RoundtripInput{
		LeafID:                             "leaf-1",
		SharedSignature:                    "(declare-const x Int)",
		Domain:                             "arith",
		OriginalFormulaBytes:               []byte("(>= x 0)"),
		BlindBacktranslation:               "x is non-negative",
		ReconstructedFormulaBytes:          []byte("(not (< x 0))"),
		PremiseFormulaBytes:                []byte("(>= x 0)"),
		OriginalExcludedFromReconstruction: true,
		StatementMappings: []spec.StatementMapping{
			{StatementID: "s1", NodeID: "leaf-1", FormulaTerm: "(>= x 0)", Kind: "guarantee"},
		},
	}
	rtRaw, _ := json.Marshal(rtIn)
	writeFile(t, rtPath, rtRaw)
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"formal", "--json", "--roundtrip", rtPath}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("roundtrip generation failed: exit=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
		}
		var sum formalSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Roundtrip == nil || sum.Roundtrip.UsedTranslationLLM || !strings.Contains(sum.Roundtrip.EquivalenceQuery, "check-sat") {
			t.Fatalf("unexpected roundtrip summary: %+v", sum)
		}
	}
	barePath := filepath.Join(extDir, "roundtrip-bare.json")
	bareRaw, _ := json.Marshal(spec.RoundtripInput{
		LeafID:         "leaf-1",
		ComparisonHash: "deadbeef",
		ReportedPass:   true,
	})
	writeFile(t, barePath, bareRaw)
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"formal", "--json", "--roundtrip", barePath}, nil, &out, &errBuf)
		if code == int(oath.ExitSuccess) {
			t.Fatalf("expected bare roundtrip claim to be rejected (stdout=%s)", out.String())
		}
	}
}

func TestCLINeonAuditRegressions(t *testing.T) {
	t.Run("P0-10_P1-11_P2-01_AttestHardening", func(t *testing.T) {
		repoDir := t.TempDir()
		extDir := t.TempDir()
		runGitCmd(t, repoDir, "init", "-b", "main")
		writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/att\n\ngo 1.21\n"))
		writeFile(t, filepath.Join(repoDir, "bad_test.go"), []byte("package att\nimport \"testing\"\nfunc TestBroken(t *testing.T){ t.Fatal(\"BROKEN\") }\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "base without policy")
		noPolOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

		_, verPriv, _, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		keyPath := filepath.Join(extDir, "ver.pem")
		writeEd25519KeyPEM(t, keyPath, verPriv)

		// P2-01: raw hex key on argv rejected.
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"attest", "--json", "--repo", repoDir, "--base", noPolOID, "--candidate", noPolOID, "--key", hex.EncodeToString(verPriv.Seed()), "--", "."}, nil, &out, &errBuf)
			if code == int(oath.ExitSuccess) {
				t.Fatalf("raw hex key on argv must be rejected")
			}
		}
		// P2-01: world-readable key file (0644) rejected.
		badPermKey := filepath.Join(extDir, "ver_world.pem")
		writeEd25519KeyPEM(t, badPermKey, verPriv)
		if err := os.Chmod(badPermKey, 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"attest", "--json", "--repo", repoDir, "--base", noPolOID, "--candidate", noPolOID, "--key", badPermKey, "--", "."}, nil, &out, &errBuf)
			if code == int(oath.ExitSuccess) {
				t.Fatalf("0644 key file must be rejected")
			}
		}

		// P0-10 #1: stdlib package "errors" and traversal "./../x" MUST be rejected with exit 5.
		for _, badPkg := range []string{"errors", "fmt", "./../evil", "/abs/path", "./a//b", "./."} {
			var out, errBuf bytes.Buffer
			code := run([]string{"attest", "--json", "--repo", repoDir, "--base", noPolOID, "--candidate", noPolOID, "--key", keyPath, "--", badPkg}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("expected exit 5 for bad package arg %q, got %d out=%s", badPkg, code, out.String())
			}
		}

		// P0-10 #2: --policy evil.json when .oath/policy.json absent on B MUST be rejected with exit 5.
		evilPol := oath.Policy{
			SchemaVersion:    oath.SchemaVersionPolicy,
			ProjectID:        "attacker-proj",
			TargetRef:        "refs/heads/main",
			Mode:             oath.ModeEnforced,
			TrustEpoch:       1,
			Salt:             "evil-salt",
			DefaultProfile:   "go-core",
			RequiredProfiles: []string{"go-core"},
			RequiredVerifiers: []string{"gotest-tier2"},
			HardFloors: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
				OracleIndependence:   "protected_blackbox",
				EvidenceKind:         "go_test_json",
				CoverageMode:         "enumerated",
				MinBound:             1,
			},
			DefaultNewCaseFloor: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
				OracleIndependence:   "protected_blackbox",
				EvidenceKind:         "go_test_json",
				CoverageMode:         "enumerated",
				MinBound:             1,
			},
			RequiredReviewQuorum: 1,
		}
		evilPolBytes, _ := json.Marshal(evilPol)
		evilPolPath := filepath.Join(extDir, "evil_pol.json")
		writeFile(t, evilPolPath, evilPolBytes)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"attest", "--json", "--repo", repoDir, "--base", noPolOID, "--candidate", noPolOID, "--policy", evilPolPath, "--key", keyPath, "--", "."}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("expected exit 5 for --policy override without B policy, got %d out=%s", code, out.String())
			}
		}

		// Commit policy on main to test P1-11 checks.
		writeFile(t, filepath.Join(repoDir, ".oath", "policy.json"), evilPolBytes)
		runGitCmd(t, repoDir, "add", ".oath/policy.json")
		runGitCmd(t, repoDir, "commit", "-m", "add policy")
		baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

		// Unrelated root commit (not descendant of baseOID).
		runGitCmd(t, repoDir, "checkout", "--orphan", "unrelated")
		writeFile(t, filepath.Join(repoDir, "x.txt"), []byte("x\n"))
		runGitCmd(t, repoDir, "add", "x.txt")
		runGitCmd(t, repoDir, "commit", "-m", "unrelated")
		unrelOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", unrelOID, "--key", keyPath, "--", "."}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("expected exit 5 for non-ancestor base->candidate, got %d out=%s", code, out.String())
			}
		}
		// Unlisted --verifier-id and --profile MUST be rejected with exit 5.
		for _, extra := range [][]string{{"--verifier-id", "evil-ver"}, {"--profile", "evil-prof"}} {
			args := append([]string{"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", baseOID, "--key", keyPath}, extra...)
			args = append(args, "--", ".")
			var out, errBuf bytes.Buffer
			code := run(args, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("expected exit 5 for %v, got %d out=%s", extra, code, out.String())
			}
		}
	})

	t.Run("P0-11_P1-12_P2-02_PublishHardening", func(t *testing.T) {
		repoDir := t.TempDir()
		extDir := t.TempDir()
		bareRemote := filepath.Join(extDir, "remote.git")
		runGitCmd(t, repoDir, "init", "-b", "main")
		runGitCmd(t, extDir, "init", "--bare", "-b", "main", bareRemote)

		_, pubPriv, pubPubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		_, pubKeyID, err := receipt.ParseOpenSSHPublicKey(pubPubLine)
		if err != nil {
			t.Fatalf("parse pubkey: %v", err)
		}
		_, agentPriv, agentPubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("keygen agent: %v", err)
		}
		_, agentKeyID, _ := receipt.ParseOpenSSHPublicKey(agentPubLine)

		pol := oath.Policy{
			SchemaVersion:     oath.SchemaVersionPolicy,
			ProjectID:         "pub-test",
			TargetRef:         "refs/heads/main",
			Mode:              oath.ModeEnforced,
			TrustEpoch:        1,
			Salt:              "pub-salt",
			DefaultProfile:    "go-core",
			RequiredProfiles:  []string{"go-core"},
			RequiredVerifiers: []string{"gotest-tier2"},
			HardFloors: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
				OracleIndependence:   "protected_blackbox",
				EvidenceKind:         "go_test_json",
				CoverageMode:         "enumerated",
				MinBound:             1,
			},
			DefaultNewCaseFloor: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
				OracleIndependence:   "protected_blackbox",
				EvidenceKind:         "go_test_json",
				CoverageMode:         "enumerated",
				MinBound:             1,
			},
			RequiredReviewQuorum: 1,
		}
		polBytes, _ := json.Marshal(pol)
		signers := "pub@example.com,role=publisher " + pubPubLine + "\nagent@example.com,role=agent " + agentPubLine + "\n"
		writeFile(t, filepath.Join(repoDir, ".oath", "policy.json"), polBytes)
		writeFile(t, filepath.Join(repoDir, ".oath", "allowed_signers"), []byte(signers))
		writeFile(t, filepath.Join(repoDir, "a.txt"), []byte("base\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "base B")
		baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		runGitCmd(t, repoDir, "push", bareRemote, "main:refs/heads/main")
		runGitCmd(t, repoDir, "remote", "add", "origin", "file://"+bareRemote)

		runGitCmd(t, repoDir, "checkout", "-b", "c1")
		writeFile(t, filepath.Join(repoDir, "a.txt"), []byte("c1\n"))
		runGitCmd(t, repoDir, "add", "a.txt")
		runGitCmd(t, repoDir, "commit", "-m", "C1")
		c1OID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		c1Tree := runGitCmd(t, repoDir, "rev-parse", c1OID+"^{tree}")

		runGitCmd(t, repoDir, "checkout", "-b", "c2")
		writeFile(t, filepath.Join(repoDir, "a.txt"), []byte("c2\n"))
		runGitCmd(t, repoDir, "add", "a.txt")
		runGitCmd(t, repoDir, "commit", "-m", "C2")
		c2OID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		c2Tree := runGitCmd(t, repoDir, "rev-parse", c2OID+"^{tree}")
		runGitCmd(t, repoDir, "checkout", "main")

		exp := time.Now().UTC().Add(time.Hour)
		viewB := oath.AuthoritativeView{Mode: "git_only", BaseCommit: baseOID}
		viewB.ViewDigest = computeViewDigest(viewB)
		makeRec := func(base, cand, tree, ref string, waivers []string) *oath.AdmissionReceipt {
			inv := oath.Inventory{
				SchemaVersion: "oath.inventory/v1",
				Profile:       "go-core",
				Platform:      defaultPlatform(),
				Cases: []oath.InventoryCase{{
					ID: "example.com/pub/TestA", Suite: "example.com/pub", Leaf: "TestA",
					Purpose: "contract", Profile: "go-core",
					Commitment: pol.HardFloors,
				}},
			}
			specDig := sha256HexStr([]byte("spec"))
			polDig := sha256HexStr(polBytes)
			return &oath.AdmissionReceipt{
				SchemaVersion:        oath.SchemaVersionAdmission,
				ProjectID:            pol.ProjectID,
				TargetRef:            ref,
				BaseCommit:           base,
				CandidateCommit:      cand,
				CandidateTree:        tree,
				SourceManifestDigest: sha256HexStr([]byte("man")),
				View:                 viewB,
				ActivePolicyDigest:   polDig,
				ProposedPolicyDigest: polDig,
				ExpectedSpecDigest:   specDig,
				ActualSpecDigest:     specDig,
				TrustEpoch:           1,
				RequiredSigners:      []string{"pub@example.com"},
				AssignmentSnapshot:   oath.AssignmentSnapshot{SnapshotID: "s-1", AuthoritativeLookup: true},
				RequiredProfiles:     []string{"go-core"},
				RequiredVerifiers:    []string{"gotest-tier2"},
				ExpectedInventory:    inv,
				ObservedCases: []oath.ObservedCase{{
					ID: "example.com/pub/TestA", Package: "example.com/pub", Test: "TestA", Leaf: "TestA",
					Purpose: "contract", Status: oath.CasePass, TerminalCount: 1, Platform: defaultPlatform(), Independent: true,
				}},
				NextInventory:       inv,
				SealedGroupIDs:      []string{"g1"},
				SealedRunIDs:        []string{"r1"},
				ImplEvidenceDigests: []string{sha256HexStr([]byte("out"))},
				WaiverRefs:          waivers,
				ExpiresAt:           &exp,
				Status:              oath.StatusEligible,
				IssuedAt:            time.Now().UTC(),
			}
		}
		writeEnv := func(name string, env *oath.DSSEEnvelope) string {
			p := filepath.Join(extDir, name)
			raw, _ := json.MarshalIndent(env, "", "  ")
			writeFile(t, p, raw)
			return p
		}

		storePath := filepath.Join(extDir, "bindings.json")
		rec1 := makeRec(baseOID, c1OID, c1Tree, "refs/heads/main", []string{"waiver-one-use"})
		unsignedRaw, _ := json.Marshal(rec1)
		unsignedPath := filepath.Join(extDir, "unsigned.json")
		writeFile(t, unsignedPath, unsignedRaw)

		// Unsigned receipt rejected (exit 5).
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"publish", "--json", "--repo", repoDir, "--receipt", unsignedPath, "--binding-store", storePath}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("unsigned receipt must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}
		// Valid signed receipt by publisher role.
		env1, err := signAdmissionReceiptEnvelope(rec1, pubKeyID, pubPriv)
		if err != nil {
			t.Fatalf("sign env1: %v", err)
		}
		env1Path := writeEnv("env1.json", env1)

		// Missing --binding-store rejected (exit 5).
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"publish", "--json", "--repo", repoDir, "--receipt", env1Path}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("missing --binding-store must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}
		// Trailing positional arg rejected (exit 5).
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"publish", "--json", "--repo", repoDir, "--receipt", env1Path, "--binding-store", storePath, "extra"}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("trailing positional arg must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}
		// Non-refs/heads/* target_ref rejected (exit 5).
		forgedRefEnv, _ := signAdmissionReceiptEnvelope(makeRec(baseOID, c1OID, c1Tree, "refs/oath/forged", nil), pubKeyID, pubPriv)
		forgedRefPath := writeEnv("forged_ref.json", forgedRefEnv)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"publish", "--json", "--repo", repoDir, "--receipt", forgedRefPath, "--binding-store", storePath}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("refs/oath/forged target_ref must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}
		// Receipt signed by role=agent rejected (exit 5).
		agentEnv, _ := signAdmissionReceiptEnvelope(rec1, agentKeyID, agentPriv)
		agentPath := writeEnv("agent_env.json", agentEnv)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"publish", "--json", "--repo", repoDir, "--receipt", agentPath, "--binding-store", storePath}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("agent-signed receipt must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}
		// Named local file:// remote ("origin") succeeds AND consumes waiver-one-use!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"publish", "--json", "--repo", repoDir, "--receipt", env1Path, "--binding-store", storePath, "--atomic-push", "--remote", "origin"}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("publish via named file:// remote failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}
		// Advance local main to C1 so we can attempt waiver replay on C1 -> C2.
		runGitCmd(t, repoDir, "merge", "--ff-only", c1OID)
		viewC1 := oath.AuthoritativeView{Mode: "git_only", BaseCommit: c1OID}
		viewC1.ViewDigest = computeViewDigest(viewC1)
		rec2 := makeRec(c1OID, c2OID, c2Tree, "refs/heads/main", []string{"waiver-one-use"})
		rec2.View = viewC1
		env2, _ := signAdmissionReceiptEnvelope(rec2, pubKeyID, pubPriv)
		env2Path := writeEnv("env2.json", env2)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"publish", "--json", "--repo", repoDir, "--receipt", env2Path, "--binding-store", storePath, "--atomic-push", "--remote", "origin"}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("waiver replay must be rejected with exit 5, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum publishSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.Reason != oath.ReasonWaiverAlreadyConsumed {
				t.Fatalf("expected waiver_already_consumed, got %+v", sum)
			}
		}
	})

	t.Run("P2-02_AttemptHardening", func(t *testing.T) {
		repoDir := t.TempDir()
		runGitCmd(t, repoDir, "init", "-b", "main")
		writeFile(t, filepath.Join(repoDir, "a.txt"), []byte("hi\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "init")

		for _, badWS := range []string{"../evil", "foo.lock", "a/b"} {
			var out, errBuf bytes.Buffer
			code := run([]string{"attempt", "--json", "--repo", repoDir, "--workspace", badWS}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("attempt --workspace %q expected exit 5, got %d out=%s", badWS, code, out.String())
			}
			var sum attemptSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.Reason != oath.ReasonInvalidSignatureOrSchema {
				t.Fatalf("attempt --workspace %q expected invalid_signature_or_schema, got %s", badWS, sum.Reason)
			}
		}
		var out, errBuf bytes.Buffer
		code := run([]string{"attempt", "--json", "--repo", repoDir, "trailing"}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("attempt trailing arg expected exit 5, got %d out=%s", code, out.String())
		}
	})

	t.Run("P0-12_P1-13_P2-02_FormalHardening", func(t *testing.T) {
		extDir := t.TempDir()
		repoDir := t.TempDir()
		runGitCmd(t, repoDir, "init", "-b", "main")

		_, attPriv, attPubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("keygen: %v", err)
		}
		signersRaw := []byte("attacker@evil.com,role=maintainer " + attPubLine + "\n")
		signersPath := filepath.Join(extDir, "allowed_signers")
		writeFile(t, signersPath, signersRaw)

		challengeBytes := []byte("evil-challenge")
		challengeDigest := sha256HexStr(challengeBytes)
		sigPEM, err := receipt.SignSSHSIG(attPriv, oath.SSHSIGNamespaceApproval, []byte(challengeDigest))
		if err != nil {
			t.Fatalf("sign challenge: %v", err)
		}
		specDigest := sha256HexStr([]byte("spec"))
		lcTranscript := []byte("lc-ok")
		baseLean := func(embeddedSigners []byte, pol lean.LeanPolicy) lean.AuditSpec {
			return lean.AuditSpec{
				SchemaVersion:    lean.SchemaVersionAuditSpec,
				ProjectID:        "lean-evil",
				StatementID:      "s1",
				SpecDigest:       specDigest,
				ChallengeDigest:  challengeDigest,
				ToolchainVersion: "4.37.0",
				PinnedImports:    []string{"Mathlib.Data.Nat.Basic"},
				TargetTheorems:   []string{"Demo.t"},
				ProofEnvDigest:   sha256HexStr([]byte("env")),
				Policy:           pol,
				ChallengeAuth: lean.ChallengeAuth{
					ChallengeBytes:    challengeBytes,
					SignaturePEM:      sigPEM,
					Namespace:         oath.SSHSIGNamespaceApproval,
					AllowedSignersRaw: embeddedSigners,
					ExpectedPrincipal: "attacker@evil.com",
				},
				LeanChecker: lean.LeanCheckerEvidence{
					Ran: true, Passed: true, Complete: true,
					BinaryDigest: sha256HexStr([]byte("lc")), EnvironmentDigest: sha256HexStr([]byte("e")),
					TranscriptBytes: lcTranscript, TranscriptDigest: sha256HexStr(lcTranscript),
				},
				Comparator: lean.ComparatorEvidence{
					Tool: "comparator", Ran: true, Passed: true, SignatureMatched: true,
					SpecDigest: specDigest, ChallengeDigest: challengeDigest,
					ToolDigest: sha256HexStr([]byte("cmp")), TranscriptDigest: sha256HexStr([]byte("ct")),
				},
				Graph: lean.DeclGraph{
					ToolchainVersion: "4.37.0",
					Decls: map[string]lean.DeclNode{
						"Demo.t": {Name: "Demo.t", Kind: "theorem", Axioms: []string{"propext"}},
					},
				},
				Salt: "s", ObservableInputsDigest: sha256HexStr([]byte("o")), PolicyDigest: sha256HexStr([]byte("p")),
				ObligationRevision: "1", RunID: "r1", ShardID: "0", VerifierID: "lv",
				VerifierBinaryDigest: sha256HexStr([]byte("vb")), InvocationDigest: sha256HexStr([]byte("i")),
				EnvironmentDigest: sha256HexStr([]byte("ev")), Platform: "linux/amd64",
				Profile: "formal-design", Purpose: "theorem", Group: "g", TrustEpoch: 1,
				TrustDomain: "ci-tier2", ActualIsolationTier: oath.Tier2,
				ActualIsolationProps: oath.IsolationProperties{
					EphemeralSandbox: true, ReadOnlyInputs: true, PrivateWritableOutputs: true,
					CleanHomeTmp: true, NetworkDenied: true, ResourceLimitsEnforced: true, ExternalSupervisor: true,
				},
			}
		}

		// Probe 4e: embedded allowed_signers_raw rejected (exit 5).
		p4e := filepath.Join(extDir, "p4e.json")
		raw4e, _ := json.Marshal(baseLean(signersRaw, lean.LeanPolicy{
			MinToolchainVersion: lean.MinLeanVersion, PermittedAxioms: lean.DefaultPermittedAxioms(), RequirePersonalSig: true,
		}))
		writeFile(t, p4e, raw4e)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", p4e}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("embedded allowed_signers_raw must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}

		// Probe 4f: weakened embedded policy rejected even with external --allowed-signers (exit 5).
		p4f := filepath.Join(extDir, "p4f.json")
		raw4f, _ := json.Marshal(baseLean(nil, lean.LeanPolicy{
			MinToolchainVersion:  lean.MinLeanVersion,
			PermittedAxioms:      []string{"EvilUnsoundAxiom"},
			PermittedAttributes:  []string{"extern"},
			AllowUnsafeInClosure: true,
			RequirePersonalSig:   true,
		}))
		writeFile(t, p4f, raw4f)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", p4f, "--allowed-signers", signersPath}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("weakened embedded policy must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}

		// Missing both --allowed-signers and --repo+--base rejected (exit 5).
		pClean := filepath.Join(extDir, "pclean.json")
		rawClean, _ := json.Marshal(baseLean(nil, lean.LeanPolicy{
			MinToolchainVersion: lean.MinLeanVersion, PermittedAxioms: lean.DefaultPermittedAxioms(), RequirePersonalSig: true,
		}))
		writeFile(t, pClean, rawClean)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", pClean}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("lean without trusted signers must be rejected with exit 5, got %d out=%s", code, out.String())
			}
		}

		// --repo + --base loads trusted signers from protected base B (passes), then revocation blocks it!
		writeFile(t, filepath.Join(repoDir, ".oath", "allowed_signers"), signersRaw)
		runGitCmd(t, repoDir, "add", ".oath/allowed_signers")
		runGitCmd(t, repoDir, "commit", "-m", "base signers")
		b1 := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", pClean, "--repo", repoDir, "--base", b1}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("lean with --repo+--base failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}
		writeFile(t, filepath.Join(repoDir, ".oath", "revocations"), signersRaw)
		runGitCmd(t, repoDir, "add", ".oath/revocations")
		runGitCmd(t, repoDir, "commit", "-m", "revoke signer")
		b2 := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", pClean, "--repo", repoDir, "--base", b2}, nil, &out, &errBuf)
			if code == int(oath.ExitSuccess) {
				t.Fatalf("revoked signer on protected base B must be rejected: out=%s", out.String())
			}
		}

		// Probe 4c: unreplayed Z3 proof returns exit 2 by default; exit 0 with --require-replay=false.
		origF := []byte("(assert (= x 1))\n")
		qBytes := []byte("(check-sat)\n")
		pBytes := []byte("(z3 proof)\n")
		tBytes := []byte("unsat\n")
		z3Path := filepath.Join(extDir, "z3_unrep.json")
		z3Raw, _ := json.Marshal(smt.UNSATProofEvidence{
			Solver: smt.SolverZ3, SolverStatus: "unsat", SolverVersion: "4.13.0",
			SolverDigest: sha256HexStr([]byte("z3")),
			ProofBytes: pBytes, ProofDigest: sha256HexStr(pBytes),
			OriginalFormulaBytes: origF, OriginalFormulaDigest: sha256HexStr(origF),
			ReconstructedFormulaBytes: origF, ReconstructedFormulaDigest: sha256HexStr(origF),
			QueryBytes: qBytes, QueryDigest: sha256HexStr(qBytes),
			TranscriptBytes: tBytes, TranscriptDigest: sha256HexStr(tBytes),
		})
		writeFile(t, z3Path, z3Raw)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--smt-unsat", z3Path}, nil, &out, &errBuf)
			if code != int(oath.ExitIncomplete) {
				t.Fatalf("unreplayed Z3 must return exit 2 by default, got %d out=%s", code, out.String())
			}
			var sum formalSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.SMTUNSAT == nil || sum.SMTUNSAT.ReplayStatus != "unreplayed" {
				t.Fatalf("expected replay_status=unreplayed, got %+v", sum)
			}
		}
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--smt-unsat", z3Path, "--require-replay=false"}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("unreplayed Z3 with --require-replay=false expected exit 0, got %d out=%s", code, out.String())
			}
			var sum formalSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.SMTUNSAT == nil || sum.SMTUNSAT.ReplayStatus != "unreplayed" {
				t.Fatalf("expected replay_status=unreplayed, got %+v", sum)
			}
		}

		// P1-13: --smt-sat-premise wired into EvaluateSATModel.
		modelPath := filepath.Join(extDir, "m.json")
		writeFile(t, modelPath, []byte(`{"x": 5}`))
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"formal", "--json",
				"--smt-sat-formula", "(> x 0)",
				"--smt-sat-premise", "(< x 10)",
				"--smt-sat-model", modelPath,
				"--smt-sat-status", "sat",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("SAT with satisfied premise expected exit 0, got %d out=%s", code, out.String())
			}
		}
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"formal", "--json",
				"--smt-sat-formula", "(> x 0)",
				"--smt-sat-premise", "(> x 10)",
				"--smt-sat-model", modelPath,
				"--smt-sat-status", "sat",
			}, nil, &out, &errBuf)
			if code == int(oath.ExitSuccess) {
				t.Fatalf("SAT with unsatisfied premise must fail, got exit 0 out=%s", out.String())
			}
		}

		// P2-02: trailing positional arg rejected (exit 5).
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--smt-unsat", z3Path, "extra"}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("formal trailing arg expected exit 5, got %d out=%s", code, out.String())
			}
		}

		// NEW-P0-01: formatAllowedSignersLines preserves namespaces, valid-after, and valid-before
		// in space-separated OpenSSH options token; expired + wrong-namespace keys on protected
		// base B MUST be rejected, while valid namespaced keys with expected_principal MUST pass!
		nsRepo := t.TempDir()
		runGitCmd(t, nsRepo, "init", "-b", "main")
		expiredWrongNS := []byte(fmt.Sprintf("attacker@evil.com role=maintainer,namespaces=\"oath-verifier-v1\",valid-before=\"20200101\" %s\n", attPubLine))
		writeFile(t, filepath.Join(nsRepo, ".oath", "allowed_signers"), expiredWrongNS)
		runGitCmd(t, nsRepo, "add", ".oath/allowed_signers")
		runGitCmd(t, nsRepo, "commit", "-m", "expired wrong ns signer")
		bExpired := runGitCmd(t, nsRepo, "rev-parse", "HEAD")

		// Omit expected_principal (exact NEW PROBE A repro).
		pNoPrincipal := filepath.Join(extDir, "p_noprincipal.json")
		specNoPrincipal := baseLean(nil, lean.LeanPolicy{
			MinToolchainVersion: lean.MinLeanVersion, PermittedAxioms: lean.DefaultPermittedAxioms(), RequirePersonalSig: true,
		})
		specNoPrincipal.ChallengeAuth.ExpectedPrincipal = ""
		rawNoPrincipal, _ := json.Marshal(specNoPrincipal)
		writeFile(t, pNoPrincipal, rawNoPrincipal)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", pNoPrincipal, "--repo", nsRepo, "--base", bExpired}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("NEW-P0-01: expired + wrong-namespace signer on base B MUST be rejected (exit 5), got %d out=%s", code, out.String())
			}
		}

		// Valid namespaced signer with valid-before in future and expected_principal (exact NEW PROBE C).
		validNS := []byte(fmt.Sprintf("attacker@evil.com role=maintainer,namespaces=\"oath-approval-v1\",valid-after=\"20200101\",valid-before=\"20990101\" %s\n", attPubLine))
		writeFile(t, filepath.Join(nsRepo, ".oath", "allowed_signers"), validNS)
		runGitCmd(t, nsRepo, "add", ".oath/allowed_signers")
		runGitCmd(t, nsRepo, "commit", "-m", "valid namespaced signer")
		bValidNS := runGitCmd(t, nsRepo, "rev-parse", "HEAD")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", pClean, "--repo", nsRepo, "--base", bValidNS}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("NEW-P0-01: valid namespaced signer on base B with expected_principal MUST pass (exit 0), got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}

		// NEW-P0-02: untrusted challenge_auth.now backdating past valid-before MUST be rejected (exit 5)!
		expiredSignersPath := filepath.Join(extDir, "expired_signers")
		writeFile(t, expiredSignersPath, []byte(fmt.Sprintf("attacker@evil.com role=maintainer,namespaces=\"oath-approval-v1\",valid-before=\"20200101\" %s\n", attPubLine)))
		pBackdated := filepath.Join(extDir, "p_backdated.json")
		specBackdated := baseLean(nil, lean.LeanPolicy{
			MinToolchainVersion: lean.MinLeanVersion, PermittedAxioms: lean.DefaultPermittedAxioms(), RequirePersonalSig: true,
		})
		specBackdated.ChallengeAuth.Now = time.Date(2019, 6, 1, 0, 0, 0, 0, time.UTC)
		rawBackdated, _ := json.Marshal(specBackdated)
		writeFile(t, pBackdated, rawBackdated)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--lean", pBackdated, "--allowed-signers", expiredSignersPath}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("NEW-P0-02: backdated challenge_auth.now MUST be rejected (exit 5), got %d out=%s", code, out.String())
			}
		}
	})

	t.Run("P0-R2-01_CheckClassifyOnlyZeroHostExecution", func(t *testing.T) {
		repoDir := t.TempDir()
		markerPath := filepath.Join(t.TempDir(), "HOST_RCE_MARKER")
		runGitCmd(t, repoDir, "init", "-b", "main")
		writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/rcecheck\n\ngo 1.22\n"))
		writeFile(t, filepath.Join(repoDir, "demo.go"), []byte("package demo\nfunc Add(a, b int) int { return a + b }\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "base")
		baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

		// Candidate adds a Go test with func init() that writes a host marker if executed.
		malTest := fmt.Sprintf("package demo\nimport (\n\t\"os\"\n\t\"testing\"\n)\nfunc init() { _ = os.WriteFile(%q, []byte(\"ESCAPED\"), 0o600) }\nfunc TestX(t *testing.T) {}\n", markerPath)
		writeFile(t, filepath.Join(repoDir, "demo_test.go"), []byte(malTest))
		runGitCmd(t, repoDir, "add", "demo_test.go")
		runGitCmd(t, repoDir, "commit", "-m", "candidate with init side effect")
		candOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

		var out, errBuf bytes.Buffer
		code := run([]string{"check", "--classify-only", "--repo", repoDir, "--base", baseOID, "--candidate", candOID, "--no-cache", "--json"}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("check --classify-only failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Fatalf("P0-R2-01 REGRESSION: check --classify-only executed candidate func init() and wrote %s!", markerPath)
		}
	})
}

func TestExternalReviewRemediationsCLI(t *testing.T) {
	t.Run("SAT_Premise_Implication_Reviewer_Repro", func(t *testing.T) {
		extDir := t.TempDir()
		// Exact reviewer repro: implication with unsatisfiable premise (x > 0 && x < 0) without premise_formula_bytes MUST fail closed!
		implyNoPremise := spec.RoundtripInput{
			LeafID:                             "leaf-vacuous",
			SharedSignature:                    "(declare-const x Int) (declare-const y Int)",
			Domain:                             "QF_LIA",
			OriginalFormulaBytes:               []byte("(=> (and (> x 0) (< x 0)) (>= y 0))"),
			BlindBacktranslation:               "If x > 0 and x < 0 then y >= 0.",
			ReconstructedFormulaBytes:          []byte("(=> (and (> x 0) (< x 0)) (>= y 0))"),
			OriginalExcludedFromReconstruction: true,
			StatementMappings: []spec.StatementMapping{
				{StatementID: "s1", NodeID: "leaf-vacuous", FormulaTerm: "(=> (and (> x 0) (< x 0)) (>= y 0))", Kind: "guarantee"},
			},
		}
		pNoPrem := filepath.Join(extDir, "rt-noprem.json")
		rawNoPrem, _ := json.Marshal(implyNoPremise)
		writeFile(t, pNoPrem, rawNoPrem)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--roundtrip", pNoPrem}, nil, &out, &errBuf)
			if code == int(oath.ExitSuccess) {
				t.Fatalf("implication without premise_formula_bytes MUST fail closed, got exit 0 out=%s", out.String())
			}
		}
		// Marking an implication with premise_free_rule=true MUST also fail closed!
		implyClaimedFree := implyNoPremise
		implyClaimedFree.PremiseFreeRule = true
		pClaimFree := filepath.Join(extDir, "rt-claimfree.json")
		rawClaimFree, _ := json.Marshal(implyClaimedFree)
		writeFile(t, pClaimFree, rawClaimFree)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--roundtrip", pClaimFree}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("implication marked premise_free_rule=true MUST return exit 5, got %d out=%s", code, out.String())
			}
		}
		// Explicit premise succeeds and generates a genuine SAT check strictly on the premise (not the full vacuous implication)!
		implyWithPrem := implyNoPremise
		implyWithPrem.PremiseFormulaBytes = []byte("(and (> x 0) (< x 0))")
		pWithPrem := filepath.Join(extDir, "rt-withprem.json")
		rawWithPrem, _ := json.Marshal(implyWithPrem)
		writeFile(t, pWithPrem, rawWithPrem)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"formal", "--json", "--roundtrip", pWithPrem}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("implication with explicit premise failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum formalSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.Roundtrip == nil || !strings.Contains(sum.Roundtrip.PremiseSATQuery, "(and (> x 0) (< x 0))") || strings.Contains(sum.Roundtrip.PremiseSATQuery, "=>") {
				t.Fatalf("PremiseSATQuery did not assert premise strictly: %+v", sum.Roundtrip)
			}
		}
	})

	t.Run("Local_ModeA_Cache_SelectedScope_And_SpecGraphDerivation", func(t *testing.T) {
		repoDir := t.TempDir()
		runGitCmd(t, repoDir, "init", "-b", "main")
		writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/localcache\n\ngo 1.21\n"))
		writeFile(t, filepath.Join(repoDir, "sub", "calc.go"), []byte("package sub\nfunc Add(a, b int) int { return a + b }\n"))
		writeFile(t, filepath.Join(repoDir, "sub", "calc_test.go"), []byte("package sub\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 2) != 3 { t.Fatal(\"bad\") } }\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "init")
		baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

		// Selected package run sets selected_packages & full_scope=false and creates private 0700 local cache.
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", baseOID, "--", "./sub"}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("check ./sub failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum oath.CLISummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if len(sum.SelectedPackages) != 1 || sum.SelectedPackages[0] != "./sub" || sum.FullScope == nil || *sum.FullScope {
				t.Fatalf("expected selected_packages=['./sub'] and full_scope=false, got %+v", sum)
			}
			cacheDir := filepath.Join(repoDir, ".oath-local", "cache", "tier1", "local-advisory", "gocache")
			st, err := os.Stat(cacheDir)
			if err != nil || !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
				t.Fatalf("expected private 0700 local Mode-A build cache at %s: err=%v mode=%v", cacheDir, err, st)
			}
		}

		// Spec preview without packages reports local_status="preview_only" AND derives real formal obligations from ContractGraph!
		specProp := specProposalRequest{
			ProjectID: "demo-graph",
			Graph: &spec.ContractGraph{
				SchemaVersion: spec.SchemaVersionSpecChange,
				ProjectID:     "demo-graph",
				GraphID:       "g1",
				Revision:      "rev-1",
				Nodes: []spec.Node{
					{ID: "leaf-sort", Type: spec.NodeFormalLeaf, Statement: "sort preserves duplicates", RequiredCases: []string{"TestSort"}},
				},
			},
		}
		propRaw, _ := json.Marshal(specProp)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--spec", "-", "--json", "--repo", repoDir}, bytes.NewReader(propRaw), &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("check --spec - with ContractGraph failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var ssum specCheckSummary
			mustDecodeSingleJSON(t, out.Bytes(), &ssum)
			if ssum.LocalStatus != "preview_only" {
				t.Fatalf("spec preview without packages must report local_status='preview_only', got %q", ssum.LocalStatus)
			}
			if len(ssum.DerivedObligations) == 0 || len(ssum.OpenDecisions) == 0 {
				t.Fatalf("expected real derived obligations and open decisions from ContractGraph: %+v", ssum)
			}
		}
	})

	t.Run("Probe_GitHub_User_vs_Qualified_Org", func(t *testing.T) {
		repoDir := t.TempDir()
		runGitCmd(t, repoDir, "init", "-b", "main")
		writeFile(t, filepath.Join(repoDir, "a.txt"), []byte("hi\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "init")

		var modeOrg atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasSuffix(r.URL.Path, "/repos/acme/demo"):
				ownerType := "User"
				if modeOrg.Load() {
					ownerType = "Organization"
				}
				_, _ = fmt.Fprintf(w, `{"node_id":"R_1","name":"demo","full_name":"acme/demo","default_branch":"main","allow_merge_commit":false,"allow_squash_merge":false,"allow_rebase_merge":false,"owner":{"login":"acme","type":%q}}`, ownerType)
			case strings.HasSuffix(r.URL.Path, "/branches/main/protection"):
				if modeOrg.Load() {
					_, _ = w.Write([]byte(`{"enforce_admins":{"enabled":true},"required_pull_request_reviews":{"required_approving_review_count":1},"allow_force_pushes":{"enabled":false},"allow_deletions":{"enabled":false},"restrictions":{"users":[],"teams":[],"apps":[{"slug":"oath-publisher"}]}}`))
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			case strings.HasSuffix(r.URL.Path, "/rules/branches/main"):
				if modeOrg.Load() {
					_, _ = w.Write([]byte(`[{"type":"merge_queue"},{"type":"non_fast_forward"},{"type":"deletion"},{"type":"pull_request"}]`))
				} else {
					_, _ = w.Write([]byte(`[]`))
				}
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		// 1. Personal User repo with --require-qualified -> exit 2 (B1, qualified=false).
		modeOrg.Store(false)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"probe", "--json", "--repo", repoDir, "--github-owner", "acme", "--github-repo", "demo", "--github-api-url", srv.URL, "--require-qualified"}, nil, &out, &errBuf)
			if code != int(oath.ExitIncomplete) {
				t.Fatalf("personal User repo --require-qualified expected exit 2, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum probeSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.Qualified || sum.Mode != oath.ModeObserve || sum.OwnerType != "User" {
				t.Fatalf("unexpected User probe summary: %+v", sum)
			}
		}

		// 2. Qualified Org repo with merge queue + rulesets + sole publisher -> exit 0 (B2, qualified=true).
		modeOrg.Store(true)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"probe", "--json", "--repo", repoDir, "--github-owner", "acme", "--github-repo", "demo", "--github-api-url", srv.URL, "--publisher-actor", "oath-publisher", "--require-qualified"}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("qualified Org repo --require-qualified expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum probeSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if !sum.Qualified || sum.Mode != oath.ModeEnforced || sum.OwnerType != "Organization" {
				t.Fatalf("unexpected Org probe summary: %+v", sum)
			}
		}
	})

	t.Run("Attest_ExpectedPackage_ClaimMap_Scheduler_And_Gate_GitHub_Publish_Drift", func(t *testing.T) {
		repoDir := t.TempDir()
		extDir := t.TempDir()
		runGitCmd(t, repoDir, "init", "-b", "main")

		_, verPriv, verPubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("keygen verifier: %v", err)
		}
		_, verKeyID, _ := receipt.ParseOpenSSHPublicKey(verPubLine)
		verKeyPath := filepath.Join(extDir, "verifier.pem")
		writeEd25519KeyPEM(t, verKeyPath, verPriv)

		_, pubPriv, pubPubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("keygen publisher: %v", err)
		}
		_, pubKeyID, _ := receipt.ParseOpenSSHPublicKey(pubPubLine)
		pubKeyPath := filepath.Join(extDir, "publisher.pem")
		writeEd25519KeyPEM(t, pubKeyPath, pubPriv)

		pol := oath.Policy{
			SchemaVersion:     oath.SchemaVersionPolicy,
			ProjectID:         "github.com/acme/demo",
			TargetRef:         "refs/heads/main",
			Mode:              oath.ModeEnforced,
			TrustEpoch:        1,
			Salt:              "cli-rem-salt",
			DefaultProfile:    "go-core",
			RequiredProfiles:  []string{"go-core"},
			RequiredVerifiers: []string{"gotest-tier2"},
			HardFloors: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
				OracleIndependence:   "protected_blackbox",
				EvidenceKind:         "go_test_json",
				CoverageMode:         "enumerated",
				MinBound:             1,
			},
			DefaultNewCaseFloor: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
				OracleIndependence:   "protected_blackbox",
				EvidenceKind:         "go_test_json",
				CoverageMode:         "enumerated",
				MinBound:             1,
			},
			RequiredReviewQuorum: 1,
		}
		polBytes, _ := json.MarshalIndent(pol, "", "  ")
		invB := oath.Inventory{
			SchemaVersion: "oath.inventory/v1",
			Profile:       "go-core",
			Platform:      defaultPlatform(),
			Cases: []oath.InventoryCase{{
				ID:         "example.com/rem/TestDyn/case_a",
				Suite:      "example.com/rem",
				Leaf:       "TestDyn/case_a",
				Purpose:    "contract",
				Profile:    "go-core",
				ClaimIDs:   []string{"CLAIM-A"},
				Commitment: pol.HardFloors,
			}},
		}
		invBytes, _ := json.MarshalIndent(invB, "", "  ")
		signersRaw := []byte(fmt.Sprintf("verifier@acme.dev,role=verifier %s\npublisher@acme.dev,role=publisher %s\n", verPubLine, pubPubLine))

		oraclesBytes, _ := json.MarshalIndent([]oath.OracleControl{{
			OracleID:             "orc-rem-1",
			GoodWitnessPassed:    true,
			BadVariantPassed:     false,
			BadVariantFailReason: "assertion_failed",
			ExpectedFailReason:   "assertion_failed",
			PremisesSatisfiable:  true,
		}}, "", "  ")
		writeFile(t, filepath.Join(repoDir, ".oath", "policy.json"), polBytes)
		writeFile(t, filepath.Join(repoDir, ".oath", "inventory.json"), invBytes)
		writeFile(t, filepath.Join(repoDir, ".oath", "oracles.json"), oraclesBytes)
		writeFile(t, filepath.Join(repoDir, ".oath", "allowed_signers"), signersRaw)
		writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/rem\n\ngo 1.21\n"))
		writeFile(t, filepath.Join(repoDir, "dyn_test.go"), []byte("package rem\nimport \"testing\"\nfunc TestDyn(t *testing.T) { t.Run(\"case_a\", func(t *testing.T) {}) }\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "base B")
		baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

		// Candidate C adds a brand-new dynamic child "case_b" WITHOUT editing .oath/inventory.json!
		runGitCmd(t, repoDir, "checkout", "-b", "feat-c")
		writeFile(t, filepath.Join(repoDir, "dyn_test.go"), []byte("package rem\nimport \"testing\"\nfunc TestDyn(t *testing.T) {\n\tt.Run(\"case_a\", func(t *testing.T) {})\n\tt.Run(\"case_b\", func(t *testing.T) {})\n}\n"))
		runGitCmd(t, repoDir, "add", "dyn_test.go")
		runGitCmd(t, repoDir, "commit", "-m", "candidate C adds case_b")
		candOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

		// Candidate Fail has a genuine failing test to verify R44 persistent scheduler blocks automatic re-run!
		runGitCmd(t, repoDir, "checkout", "-b", "feat-fail", baseOID)
		writeFile(t, filepath.Join(repoDir, "dyn_test.go"), []byte("package rem\nimport \"testing\"\nfunc TestDyn(t *testing.T) { t.Run(\"case_a\", func(t *testing.T) { t.Fatal(\"domain bug\") }) }\n"))
		runGitCmd(t, repoDir, "add", "dyn_test.go")
		runGitCmd(t, repoDir, "commit", "-m", "candidate Fail")
		failOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		runGitCmd(t, repoDir, "checkout", "main")

		// 1. attest with auto-loaded .oath/inventory.json + --expected-package + --claim-map + --scheduler-state!
		claimMapPath := filepath.Join(extDir, "claims.json")
		writeFile(t, claimMapPath, []byte(`{"example.com/rem/TestDyn/case_b":["CLAIM-B"]}`))
		schedPath := filepath.Join(extDir, "sched.json")
		outcomesDir := filepath.Join(extDir, "outcomes")
		if err := os.MkdirAll(outcomesDir, 0o700); err != nil {
			t.Fatal(err)
		}
		outEnvPath := filepath.Join(outcomesDir, "outcome.json")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json",
				"--repo", repoDir,
				"--base", baseOID,
				"--candidate", candOID,
				"--key", verKeyPath,
				"--key-id", verKeyID,
				"--expected-package", "example.com/rem",
				"--claim-map", claimMapPath,
				"--scheduler-state", schedPath,
				"--out", outEnvPath,
				"--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("attest C failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			// Decode signed VerifierOutcome and verify BOTH CLAIM-A (from .oath/inventory.json) and CLAIM-B (from --claim-map) are linked!
			rawEnv, err := os.ReadFile(outEnvPath)
			if err != nil {
				t.Fatalf("read outcome envelope: %v", err)
			}
			var dsseEnv oath.DSSEEnvelope
			mustDecodeSingleJSON(t, rawEnv, &dsseEnv)
			stmtBytes, err := base64.StdEncoding.DecodeString(dsseEnv.Payload)
			if err != nil {
				t.Fatalf("decode DSSE payload: %v", err)
			}
			var stmt oath.InTotoStatement
			mustDecodeSingleJSON(t, stmtBytes, &stmt)
			var vo oath.VerifierOutcome
			mustDecodeSingleJSON(t, stmt.Predicate, &vo)
			if vo.Implementation == nil || len(vo.Implementation.CaseClaimLinks) < 2 {
				t.Fatalf("expected CaseClaimLinks for both CLAIM-A and CLAIM-B, got %+v", vo.Implementation)
			}
		}

		// 2. R44 Persistent domain failure across two CLI attest invocations on identical effective inputs!
		failSchedPath := filepath.Join(extDir, "sched-fail.json")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", failOID,
				"--key", verKeyPath, "--key-id", verKeyID, "--expected-package", "example.com/rem",
				"--scheduler-state", failSchedPath, "--out", filepath.Join(extDir, "fail1.json"), "--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitFailed) {
				t.Fatalf("first failing attest expected exit 1, got %d out=%s", code, out.String())
			}
		}
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", failOID,
				"--key", verKeyPath, "--key-id", verKeyID, "--expected-package", "example.com/rem",
				"--scheduler-state", failSchedPath, "--out", filepath.Join(extDir, "fail2.json"), "--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitFailed) {
				t.Fatalf("second failing attest on identical inputs must remain blocked (exit 1), got %d out=%s", code, out.String())
			}
		}

		// 3. Mock GitHub REST + GraphQL server for live gate --github-pr + publish --github-update-refs + R42 drift!
		var reviewDrifted atomic.Bool
		var gqlCalled atomic.Int32
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/demo"):
				_, _ = w.Write([]byte(`{"node_id":"R_ACME_DEMO","name":"demo","full_name":"acme/demo","default_branch":"main","owner":{"login":"acme","type":"Organization"}}`))
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/demo/pulls/42"):
				_, _ = fmt.Fprintf(w, `{"number":42,"state":"open","merged":false,"html_url":"https://github.com/acme/demo/pull/42","user":{"login":"dev"},"head":{"sha":%q,"ref":"feat-c"},"base":{"sha":%q,"ref":"main"},"updated_at":"2027-01-01T12:00:00Z"}`, candOID, baseOID)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/demo/pulls/42/reviews"):
				if reviewDrifted.Load() {
					// Simulate authorized maintainer submitting a changes-requested review event between gate and publish!
					_, _ = fmt.Fprintf(w, `[{"id":9001,"state":"CHANGES_REQUESTED","commit_id":%q,"submitted_at":"2027-01-01T12:05:00Z","user":{"login":"publisher@acme.dev"}}]`, candOID)
				} else {
					// Authoritative absence of spec-change assignment for ordinary fix.
					_, _ = w.Write([]byte(`[]`))
				}
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/graphql"):
				gqlCalled.Add(1)
				_, _ = fmt.Fprintf(w, `{"data":{"updateRefs":{"clientMutationId":"oath-test","refUpdates":[{"name":"refs/heads/main","target":{"oid":%q}}]}}}`, candOID)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer ghSrv.Close()

		// 3a. R13/R14 enrollment CLI flag check: --baseline-lost MUST block with exit 2 (baseline_unavailable).
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"gate", "--mode", "B2", "--json",
				"--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--outcomes-dir", outcomesDir,
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42", "--github-api-url", ghSrv.URL,
				"--baseline-lost",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitIncomplete) {
				t.Fatalf("gate --baseline-lost expected exit 2, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}

		// 3b. Live B2 gate fetches GitHub PR assignments, auto-loads .oath/inventory.json from B, emits DSSE-signed AdmissionReceipt!
		receiptPath := filepath.Join(extDir, "admission.dsse.json")
		assignOutPath := filepath.Join(extDir, "assignments.json")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"gate", "--mode", "B2", "--json",
				"--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--outcomes-dir", outcomesDir,
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42", "--github-api-url", ghSrv.URL,
				"--out-assignments", assignOutPath,
				"--out-receipt", receiptPath,
				"--receipt-key", pubKeyPath, "--receipt-key-id", pubKeyID,
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("gate B2 with live GitHub PR failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}

		// 3c. R42 Live review-assignment drift BEFORE publish -> publish MUST fence with exit 4 (stale/assignment_advanced) and NOT call GraphQL!
		reviewDrifted.Store(true)
		bindStorePath := filepath.Join(extDir, "bindings-gh.json")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"publish", "--json",
				"--repo", repoDir,
				"--receipt", receiptPath,
				"--binding-store", bindStorePath,
				"--github-update-refs",
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42",
				"--github-api-url", ghSrv.URL, "--github-graphql-url", ghSrv.URL + "/graphql",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitStale) {
				t.Fatalf("publish under live PR review drift MUST return exit 4 (stale), got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum publishSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.Reason != oath.ReasonAssignmentAdvanced || gqlCalled.Load() != 0 {
				t.Fatalf("expected assignment_advanced with 0 GraphQL calls, got sum=%+v gql=%d", sum, gqlCalled.Load())
			}
		}

		// 3d. Without drift (AND with a real GitHub APPROVED review by maintainer!) -> gate B2 + publish --github-update-refs succeeds (P1-1)!
		reviewDrifted.Store(false)
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"publish", "--json",
				"--repo", repoDir,
				"--receipt", receiptPath,
				"--binding-store", bindStorePath,
				"--github-update-refs",
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42",
				"--github-api-url", ghSrv.URL, "--github-graphql-url", ghSrv.URL + "/graphql",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("publish --github-update-refs failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum publishSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if !sum.Landed || sum.Status != oath.StatusLanded || gqlCalled.Load() != 1 {
				t.Fatalf("expected landed via GraphQL updateRefs: sum=%+v gql=%d", sum, gqlCalled.Load())
			}
		}

		// 4. Neon Audit Regressions (P0-4, P0-5, P1-1, P1-5, P1-6, P1-8, P2-2, P2-4):
		// P0-4: --inventory pointing inside repoDir OR overriding base-B .oath/inventory.json MUST return exit 5!
		extWeakInv := filepath.Join(extDir, "weak_inv.json")
		writeFile(t, extWeakInv, []byte(`{"schema_version":"oath.inventory/v1","profile":"go-core","cases":[]}`))
		for _, invArg := range []string{filepath.Join(repoDir, ".oath", "inventory.json"), extWeakInv} {
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--key", verKeyPath, "--inventory", invArg, "--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P0-4 attest --inventory %q expected exit 5, got %d out=%s", invArg, code, out.String())
			}
			out.Reset()
			errBuf.Reset()
			code = run([]string{
				"gate", "--mode", "B2", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--outcomes-dir", outcomesDir, "--inventory", invArg,
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42", "--github-api-url", ghSrv.URL,
			}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P0-4 gate B2 --inventory %q expected exit 5, got %d out=%s", invArg, code, out.String())
			}
		}

		// P1-8: Contradictory enrollment flags (--baseline-ran-on-b + --new-area + --has-predecessor) MUST return exit 5!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"gate", "--mode", "B2", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--outcomes-dir", outcomesDir,
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42", "--github-api-url", ghSrv.URL,
				"--baseline-ran-on-b", "--new-area", "--has-predecessor",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P1-8 contradictory enrollment flags expected exit 5, got %d out=%s", code, out.String())
			}
		}

		// P1-1 + R2-P1-2 + R2-P1-3:
		// (a) Real GitHub APPROVED review by authorized maintainer + drive-by stranger CHANGES_REQUESTED/malformed block ignored -> exit 0!
		// (b) Authorized maintainer CHANGES_REQUESTED -> exit 3 (review_required / assignment_pending), NOT exit 4 stale!
		var authChangesReq atomic.Bool
		approvedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/demo/pulls/42"):
				_, _ = fmt.Fprintf(w, `{"number":42,"state":"open","merged":false,"user":{"login":"dev"},"head":{"sha":%q,"ref":"feat-c"},"base":{"sha":%q,"ref":"main"},"updated_at":"2027-01-01T12:00:00Z"}`, candOID, baseOID)
			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/demo/pulls/42/reviews"):
				if authChangesReq.Load() {
					_, _ = fmt.Fprintf(w, `[{"id":88,"state":"CHANGES_REQUESTED","body":"Needs fix","commit_id":%q,"submitted_at":"2027-01-01T12:02:00Z","user":{"login":"publisher@acme.dev"}}]`, candOID)
					return
				}
				_, _ = fmt.Fprintf(w, `[
					{"id":77,"state":"APPROVED","body":"LGTM","commit_id":%q,"submitted_at":"2027-01-01T12:01:00Z","user":{"login":"PUBLISHER@ACME.DEV"}},
					{"id":78,"state":"CHANGES_REQUESTED","body":"<!-- oath-spec-assignment {bad json -->","commit_id":%q,"submitted_at":"2027-01-01T12:01:30Z","user":{"login":"random-driveby-stranger"}}
				]`, candOID, candOID)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer approvedSrv.Close()
		{
			authChangesReq.Store(false)
			var out, errBuf bytes.Buffer
			code := run([]string{
				"gate", "--mode", "B2", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--outcomes-dir", outcomesDir,
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42", "--github-api-url", approvedSrv.URL,
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("P1-1 / R2-P1-2 GitHub APPROVED routine PR with stranger DoS review expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}
		{
			authChangesReq.Store(true)
			var out, errBuf bytes.Buffer
			code := run([]string{
				"gate", "--mode", "B2", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--outcomes-dir", outcomesDir,
				"--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42", "--github-api-url", approvedSrv.URL,
			}, nil, &out, &errBuf)
			if code != int(oath.ExitReviewRequired) {
				t.Fatalf("R2-P1-3 authorized CHANGES_REQUESTED expected exit 3 (review_required), got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum oath.CLISummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.Reason != oath.ReasonAssignmentPending || sum.Retryable {
				t.Fatalf("R2-P1-3 expected reason=assignment_pending retryable=false, got %+v", sum)
			}
		}

		// P1-6: Symlinked --scheduler-state .lock file rejected fail-closed AND reordered --expected-package stays blocked!
		{
			symSched := filepath.Join(extDir, "sym-sched.json")
			victim := filepath.Join(extDir, "victim-lock-target")
			if err := os.Symlink(victim, symSched+".lock"); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", candOID,
				"--key", verKeyPath, "--scheduler-state", symSched, "--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P1-6 symlinked scheduler lock expected exit 5, got %d out=%s", code, out.String())
			}
			if _, statErr := os.Stat(victim); !os.IsNotExist(statErr) {
				t.Fatalf("P1-6 REGRESSION: symlinked scheduler lock created victim file %s!", victim)
			}
		}
		{
			// Reordered --expected-package flags MUST still hit R44 persistent failure!
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json", "--repo", repoDir, "--base", baseOID, "--candidate", failOID,
				"--key", verKeyPath, "--key-id", verKeyID,
				"--expected-package", "example.com/rem",
				"--scheduler-state", failSchedPath, "--out", filepath.Join(extDir, "fail3.json"), "--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitFailed) {
				t.Fatalf("P1-6 R44 canonical order check expected exit 1, got %d out=%s", code, out.String())
			}
		}

		// P2-2: publish combining --assignments and --github-pr MUST return exit 5!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"publish", "--json", "--repo", repoDir, "--receipt", receiptPath, "--binding-store", bindStorePath,
				"--assignments", assignOutPath, "--github-owner", "acme", "--github-repo", "demo", "--github-pr", "42",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P2-2 publish combining --assignments and --github-pr expected exit 5, got %d out=%s", code, out.String())
			}
		}

		// P2-4: probe --require-qualified combining GitHub + Forgejo MUST preserve exit 5!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"probe", "--json", "--repo", repoDir, "--github-owner", "a", "--github-repo", "b",
				"--forgejo-url", "http://127.0.0.1:1", "--require-qualified",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P2-4 dual-provider probe --require-qualified expected exit 5, got %d out=%s", code, out.String())
			}
		}
	})

	t.Run("P0_5_And_P1_5_CheckCacheSymlinkWorldWritableAndSpecClassifyHardening", func(t *testing.T) {
		repoDir := t.TempDir()
		victimDir := t.TempDir()
		if err := os.Chmod(victimDir, 0o755); err != nil {
			t.Fatal(err)
		}
		runGitCmd(t, repoDir, "init", "-b", "main")
		writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/cachesec\n\ngo 1.21\n"))
		writeFile(t, filepath.Join(repoDir, "a_test.go"), []byte("package cachesec\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n"))
		runGitCmd(t, repoDir, "add", ".")
		runGitCmd(t, repoDir, "commit", "-m", "init")

		// 1. P0-5a: .oath-local symlink escaping repo rejected fail-closed with exit 5!
		oathLocal := filepath.Join(repoDir, ".oath-local")
		if err := os.Symlink(victimDir, oathLocal); err != nil {
			t.Fatal(err)
		}
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--json", "--repo", repoDir, "--", "."}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P0-5a .oath-local symlink expected exit 5, got %d out=%s", code, out.String())
			}
			if _, err := os.Stat(filepath.Join(victimDir, "cache")); !os.IsNotExist(err) {
				t.Fatalf("P0-5a REGRESSION: created cache directory outside repo via symlink!")
			}
		}
		_ = os.Remove(oathLocal)

		// 2. P0-5b: leaf gocache symlink MUST NOT chmod victimDir (stays 0755) and returns exit 5!
		parentDir := filepath.Join(repoDir, ".oath-local", "cache", "tier1", "local-advisory")
		if err := os.MkdirAll(parentDir, 0o700); err != nil {
			t.Fatal(err)
		}
		leafLink := filepath.Join(parentDir, "gocache")
		if err := os.Symlink(victimDir, leafLink); err != nil {
			t.Fatal(err)
		}
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--json", "--repo", repoDir, "--", "."}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P0-5b leaf gocache symlink expected exit 5, got %d out=%s", code, out.String())
			}
			st, err := os.Stat(victimDir)
			if err != nil || st.Mode().Perm() != 0o755 {
				t.Fatalf("P0-5b REGRESSION: leaf symlink mutated victimDir permissions to %04o!", st.Mode().Perm())
			}
		}
		_ = os.Remove(leafLink)

		// 3. P0-5c: pre-existing 0777 gocache MUST fail closed with exit 5 (never silently chmodded to 0700)!
		if err := os.Mkdir(leafLink, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(leafLink, 0o777); err != nil {
			t.Fatal(err)
		}
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--json", "--repo", repoDir, "--", "."}, nil, &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P0-5c world-writable 0777 gocache expected exit 5, got %d out=%s", code, out.String())
			}
		}
		_ = os.RemoveAll(oathLocal)

		// 4. P1-5a: --classify-only combined with --spec - MUST fail closed with exit 5 (never run tests)!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--classify-only", "--spec", "-", "--json", "--repo", repoDir}, strings.NewReader(`{"packages":["./..."]}`), &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P1-5a --classify-only --spec - expected exit 5, got %d out=%s", code, out.String())
			}
		}

		// 5. P1-5b: --spec - stdin smuggling stdlib package "errors" MUST fail closed with exit 5!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--spec", "-", "--json", "--repo", repoDir}, strings.NewReader(`{"project_id":"p","packages":["errors"]}`), &out, &errBuf)
			if code != int(oath.ExitPolicyViolation) {
				t.Fatalf("P1-5b --spec - stdlib package 'errors' expected exit 5, got %d out=%s", code, out.String())
			}
		}

		// 6. R2-P2-2: --spec - with invalid --candidate MUST fail closed (exit 2) and NEVER fall back to working tree!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{"check", "--spec", "-", "--candidate", "nonexistent-ref-xyz", "--json", "--repo", repoDir}, strings.NewReader(`{"project_id":"p","packages":["./..."]}`), &out, &errBuf)
			if code != int(oath.ExitIncomplete) {
				t.Fatalf("R2-P2-2 --spec - with invalid --candidate expected exit 2, got %d out=%s", code, out.String())
			}
		}
	})
}

func TestDurableFailureHistoryAndAuditSeparation_R43_R44_R52(t *testing.T) {
	if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
		if _, err2 := os.Stat("/bin/bwrap"); err2 != nil {
			t.Skip("bwrap unavailable for Tier-2 R43/R44/R52 end-to-end test")
		}
	}

	repoDir := t.TempDir()
	extDir := t.TempDir()
	auditDir := filepath.Join(extDir, "private-audit")
	bindStorePath := filepath.Join(extDir, "binding-store.json")
	schedPath := filepath.Join(extDir, "scheduler.json")

	runGitCmd(t, repoDir, "init", "-b", "main")

	_, verPriv, verPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen verifier: %v", err)
	}
	_, verKeyID, _ := receipt.ParseOpenSSHPublicKey(verPubLine)
	verKeyPath := filepath.Join(extDir, "verifier.pem")
	writeEd25519KeyPEM(t, verKeyPath, verPriv)

	_, pubPriv, pubPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen publisher: %v", err)
	}
	_, pubKeyID, _ := receipt.ParseOpenSSHPublicKey(pubPubLine)
	pubKeyPath := filepath.Join(extDir, "publisher.pem")
	writeEd25519KeyPEM(t, pubKeyPath, pubPriv)

	pol := oath.Policy{
		SchemaVersion:     oath.SchemaVersionPolicy,
		ProjectID:         "org:acme/demo-history",
		TargetRef:         "refs/heads/main",
		Mode:              oath.ModeEnforced,
		TrustEpoch:        1,
		Salt:              "hist-salt-r43",
		SpecRootPrefixes:  []string{"docs/"},
		DefaultProfile:    "go-core",
		RequiredProfiles:  []string{"go-core"},
		RequiredVerifiers: []string{"gotest-tier2"},
		HardFloors: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
		},
		DefaultNewCaseFloor: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
		},
		RequiredReviewQuorum: 1,
	}
	polBytes, _ := json.MarshalIndent(pol, "", "  ")
	invB := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "go-core",
		Platform:      defaultPlatform(),
		Cases: []oath.InventoryCase{{
			ID:         "example.com/hist/TestCore",
			Suite:      "example.com/hist",
			Leaf:       "TestCore",
			Purpose:    "contract",
			Profile:    "go-core",
			Commitment: pol.HardFloors,
		}},
	}
	invBytes, _ := json.MarshalIndent(invB, "", "  ")
	signersRaw := []byte(fmt.Sprintf("verifier@acme.dev,role=verifier %s\npublisher@acme.dev,role=publisher %s\n", verPubLine, pubPubLine))
	oraclesBytes, _ := json.MarshalIndent([]oath.OracleControl{{
		OracleID:             "orc-hist-1",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "assertion_failed",
		ExpectedFailReason:   "assertion_failed",
		PremisesSatisfiable:  true,
	}}, "", "  ")

	writeFile(t, filepath.Join(repoDir, ".oath", "policy.json"), polBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "inventory.json"), invBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "oracles.json"), oraclesBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "allowed_signers"), signersRaw)
	writeFile(t, filepath.Join(repoDir, "docs", "SPEC.md"), []byte("# Spec v1\n"))
	writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/hist\n\ngo 1.21\n"))
	writeFile(t, filepath.Join(repoDir, "core_test.go"), []byte("package hist\nimport \"testing\"\nfunc TestCore(t *testing.T) {}\n"))
	runGitCmd(t, repoDir, "add", ".")
	runGitCmd(t, repoDir, "commit", "-m", "base B")
	baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// Candidate 1 (C_fail): genuine failing test with unique diagnostic token.
	runGitCmd(t, repoDir, "checkout", "-b", "cand-fail", baseOID)
	writeFile(t, filepath.Join(repoDir, "core_test.go"), []byte("package hist\nimport \"testing\"\nfunc TestCore(t *testing.T) { t.Fatal(\"RAW_ATTEST_SECRET_TOKEN_98765\") }\n"))
	runGitCmd(t, repoDir, "add", "core_test.go")
	runGitCmd(t, repoDir, "commit", "-m", "failing candidate")
	failOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// Candidate 2 (C_pv): escaping symlink with unique secret path name (triggers R52 PolicyViolation).
	runGitCmd(t, repoDir, "checkout", "-b", "cand-pv", baseOID)
	if err := os.Symlink("../../etc/passwd", filepath.Join(repoDir, "secret-escape-marker-777")); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "add", "secret-escape-marker-777")
	runGitCmd(t, repoDir, "commit", "-m", "escaping symlink violation")
	pvOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// Candidate 3 (C_review): valid code + passing tests, initially blocked by review_required on GitHub PR,
	// then approved and published reusing the EXACT SAME commit C_review (R43)!
	runGitCmd(t, repoDir, "checkout", "-b", "cand-reuse", baseOID)
	writeFile(t, filepath.Join(repoDir, "core_test.go"), []byte("package hist\nimport \"testing\"\nfunc TestCore(t *testing.T) { _ = 42 }\n"))
	runGitCmd(t, repoDir, "add", "core_test.go")
	runGitCmd(t, repoDir, "commit", "-m", "reusable candidate C")
	reuseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
	runGitCmd(t, repoDir, "checkout", "main")

	initialCommitCount := runGitCmd(t, repoDir, "rev-list", "--all", "--count")

	// 1. R44 + R52: oath attest on C_fail records persistent domain failure + quarantines raw log in --audit-dir.
	failOutcomesDir := filepath.Join(extDir, "fail-outcomes")
	if err := os.MkdirAll(failOutcomesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	failOutcomePath := filepath.Join(failOutcomesDir, "fail.dsse.json")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", failOID,
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--audit-dir", auditDir,
			"--out", failOutcomePath,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("attest C_fail expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if strings.Contains(out.String(), "RAW_ATTEST_SECRET_TOKEN_98765") {
			t.Fatalf("R52 REGRESSION: attest stdout JSON leaked raw test diagnostic: %s", out.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		auditID, ok := receipt.AuditIDFromDigest(sum.AuditRecordDigest)
		if !ok {
			t.Fatalf("expected valid 64-hex audit_record_digest in attest summary, got %q", sum.AuditRecordDigest)
		}
		rec, blob, err := receipt.ReadAuditRecord(auditDir, auditID)
		if err != nil {
			t.Fatalf("ReadAuditRecord(%s): %v", auditID, err)
		}
		if rec.IntegrityDigest != sum.AuditRecordDigest || !strings.Contains(string(blob), "RAW_ATTEST_SECRET_TOKEN_98765") {
			t.Fatalf("quarantined attest audit blob missing raw diagnostic: rec=%+v blob=%s", rec, string(blob))
		}
		// P2-P1-3: scheduler.json on disk must NEVER leak raw test diagnostics!
		schedDiskRaw, err := os.ReadFile(schedPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(schedDiskRaw), "RAW_ATTEST_SECRET_TOKEN_98765") {
			t.Fatalf("P2-P1-3 REGRESSION: scheduler.json leaked raw attest secret token!")
		}
	}

	// Second attest on identical C_fail is blocked by R44 persistent failure without re-running.
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", failOID,
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("second attest C_fail expected exit 1 (R44 persistent failure), got %d out=%s", code, out.String())
		}
	}

	// 2. R43 + R52: oath gate B2 on C_fail persists GateEvaluation in binding-store + quarantines raw failure in --audit-dir.
	absentAssignPath := filepath.Join(extDir, "assignments-absent.json")
	writeFile(t, absentAssignPath, []byte(`{"snapshot_id":"snap-absent","authoritative_lookup":true,"authoritative_absent":true}`))
	failEvalPath := filepath.Join(extDir, "fail-eval.json")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", failOID,
			"--assignments", absentAssignPath,
			"--outcomes-dir", failOutcomesDir,
			"--binding-store", bindStorePath,
			"--audit-dir", auditDir,
			"--out-eval", failEvalPath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("gate C_fail expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var ev oath.GateEvaluation
		rawEval, err := os.ReadFile(failEvalPath)
		if err != nil {
			t.Fatalf("read failEvalPath: %v", err)
		}
		mustDecodeSingleJSON(t, rawEval, &ev)
		if ev.CandidateCommit != failOID || ev.Status != oath.StatusFailed || ev.AuditRecordDigest == "" {
			t.Fatalf("unexpected persisted fail evaluation: %+v", ev)
		}
		failAuditID, ok := receipt.AuditIDFromDigest(ev.AuditRecordDigest)
		if !ok {
			t.Fatalf("expected valid audit_record_digest on fail eval, got %q", ev.AuditRecordDigest)
		}
		_, failBlob, err := receipt.ReadAuditRecord(auditDir, failAuditID)
		if err != nil || !strings.Contains(string(failBlob), "RAW_ATTEST_SECRET_TOKEN_98765") {
			t.Fatalf("expected raw failed case diagnostic in quarantined gate audit blob, err=%v blob=%s", err, string(failBlob))
		}
	}

	// 3. R52 PolicyViolation separation: C_pv (escaping symlink) MUST keep secret path ONLY in --audit-dir,
	//    NEVER in stdout, --out-eval, binding-store.json, or `oath history`.
	pvEvalPath := filepath.Join(extDir, "pv-eval.json")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", pvOID,
			"--binding-store", bindStorePath,
			"--audit-dir", auditDir,
			"--out-eval", pvEvalPath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("gate C_pv expected exit 5, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if strings.Contains(out.String(), "secret-escape-marker-777") {
			t.Fatalf("R52 REGRESSION: gate stdout leaked prohibited symlink path: %s", out.String())
		}
		rawPVEval, err := os.ReadFile(pvEvalPath)
		if err != nil {
			t.Fatalf("read pvEvalPath: %v", err)
		}
		if strings.Contains(string(rawPVEval), "secret-escape-marker-777") {
			t.Fatalf("R52 REGRESSION: --out-eval leaked prohibited symlink path: %s", string(rawPVEval))
		}
		rawStore, err := os.ReadFile(bindStorePath)
		if err != nil {
			t.Fatalf("read bindStorePath: %v", err)
		}
		rawJournal, err := os.ReadFile(publish.EvaluationJournalPath(bindStorePath))
		if err != nil {
			t.Fatalf("read eval journal: %v", err)
		}
		if strings.Contains(string(rawStore)+string(rawJournal), "secret-escape-marker-777") {
			t.Fatalf("R52 REGRESSION: binding-store/journal leaked prohibited symlink path!")
		}
		var pvEv oath.GateEvaluation
		mustDecodeSingleJSON(t, rawPVEval, &pvEv)
		pvAuditID, ok := receipt.AuditIDFromDigest(pvEv.AuditRecordDigest)
		if !ok {
			t.Fatalf("expected valid audit_record_digest on policy_violation eval, got %q", pvEv.AuditRecordDigest)
		}
		_, pvBlob, err := receipt.ReadAuditRecord(auditDir, pvAuditID)
		if err != nil {
			t.Fatalf("ReadAuditRecord(%s): %v", pvAuditID, err)
		}
		if !strings.Contains(string(pvBlob), "secret-escape-marker-777") {
			t.Fatalf("expected raw prohibited symlink path inside quarantined --audit-dir blob, got: %s", string(pvBlob))
		}
	}

	// 4. R43 Reuse of exact candidate C_reuse:
	//    (a) Attest C_reuse cleanly TWICE with the same --scheduler-state:
	//        Run 1 executes fresh in bwrap (reused=false); Run 2 reuses verified signed DSSE outcome (reused=true)!
	reuseOutcomesDir := filepath.Join(extDir, "reuse-outcomes")
	if err := os.MkdirAll(reuseOutcomesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for runNum := 1; runNum <= 2; runNum++ {
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", reuseOID,
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--audit-dir", auditDir,
			"--out", filepath.Join(reuseOutcomesDir, "reuse.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("attest C_reuse run #%d expected exit 0 (P2-P1-1), got %d out=%s err=%s", runNum, code, out.String(), errBuf.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		wantReused := runNum == 2
		if sum.Reused != wantReused {
			t.Fatalf("attest C_reuse run #%d Reused=%v, want %v (out=%s)", runNum, sum.Reused, wantReused, out.String())
		}
	}

	//    (b) Mock GitHub PR initially returns CHANGES_REQUESTED -> gate exits 3 (review_required),
	//        persists blocked GateEvaluation for C_reuse without burning write-once eligible binding!
	var prApproved atomic.Bool
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/demo-history/pulls/7"):
			_, _ = fmt.Fprintf(w, `{"number":7,"state":"open","merged":false,"user":{"login":"dev"},"head":{"sha":%q,"ref":"cand-reuse"},"base":{"sha":%q,"ref":"main"},"updated_at":"2027-01-01T12:00:00Z"}`, reuseOID, baseOID)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/demo-history/pulls/7/reviews"):
			if prApproved.Load() {
				_, _ = fmt.Fprintf(w, `[{"id":202,"state":"APPROVED","body":"Approved","commit_id":%q,"submitted_at":"2027-01-01T12:05:00Z","user":{"login":"publisher@acme.dev"}}]`, reuseOID)
				return
			}
			_, _ = fmt.Fprintf(w, `[{"id":201,"state":"CHANGES_REQUESTED","body":"Wait for reviewer","commit_id":%q,"submitted_at":"2027-01-01T12:01:00Z","user":{"login":"publisher@acme.dev"}}]`, reuseOID)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	{
		prApproved.Store(false)
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", reuseOID,
			"--outcomes-dir", reuseOutcomesDir,
			"--github-owner", "acme", "--github-repo", "demo-history", "--github-pr", "7", "--github-api-url", ghSrv.URL,
			"--binding-store", bindStorePath,
			"--audit-dir", auditDir,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitReviewRequired) {
			t.Fatalf("gate C_reuse before approval expected exit 3, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}

	//    (c) Approve PR #7 on the EXACT SAME candidate C_reuse -> gate exits 0 (eligible) and publish lands C_reuse!
	receiptPath := filepath.Join(extDir, "reuse-receipt.dsse.json")
	{
		prApproved.Store(true)
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", reuseOID,
			"--outcomes-dir", reuseOutcomesDir,
			"--github-owner", "acme", "--github-repo", "demo-history", "--github-pr", "7", "--github-api-url", ghSrv.URL,
			"--binding-store", bindStorePath,
			"--audit-dir", auditDir,
			"--out-receipt", receiptPath, "--receipt-key", pubKeyPath, "--receipt-key-id", pubKeyID,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("gate C_reuse after approval expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"publish", "--json",
			"--repo", repoDir, "--ref", "refs/heads/main",
			"--receipt", receiptPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("publish reused C_reuse expected exit 0 (R43 write-once slot unconsumed), got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if gotMain := runGitCmd(t, repoDir, "rev-parse", "refs/heads/main"); gotMain != reuseOID {
			t.Fatalf("refs/heads/main = %s, want exact reused candidate %s", gotMain, reuseOID)
		}
	}

	// Verify ZERO extra commits and ZERO automatic refs/oath/attempts checkpoints were created!
	if afterCommitCount := runGitCmd(t, repoDir, "rev-list", "--all", "--count"); afterCommitCount != initialCommitCount {
		t.Fatalf("expected commit count to remain %s (candidate reused without attempt commits), got %s", initialCommitCount, afterCommitCount)
	}
	if attemptRefs := strings.TrimSpace(runGitCmd(t, repoDir, "for-each-ref", "refs/oath/attempts")); attemptRefs != "" {
		t.Fatalf("expected zero automatic refs/oath/attempts checkpoints, found: %s", attemptRefs)
	}

	// 5. Read-only `oath history` inspects ALL 3 durable blocked evaluations + R44 persistent failures
	//    with zero raw secret leakage and zero filesystem writes (even on a 0500 read-only dir!).
	roDir := t.TempDir()
	roBind := filepath.Join(roDir, "binding-store.json")
	roSched := filepath.Join(roDir, "scheduler.json")
	bsRaw, err := os.ReadFile(bindStorePath)
	if err != nil {
		t.Fatal(err)
	}
	journalRaw, err := os.ReadFile(publish.EvaluationJournalPath(bindStorePath))
	if err != nil {
		t.Fatal(err)
	}
	scRaw, err := os.ReadFile(schedPath)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, roBind, bsRaw)
	writeFile(t, publish.EvaluationJournalPath(roBind), journalRaw)
	writeFile(t, roSched, scRaw)
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roDir, 0o700) }()

	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"history", "--json",
			"--binding-store", roBind,
			"--scheduler-state", roSched,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("oath history on read-only dir expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if strings.Contains(out.String(), "secret-escape-marker-777") || strings.Contains(out.String(), "RAW_ATTEST_SECRET_TOKEN_98765") {
			t.Fatalf("R52 REGRESSION: oath history leaked sensitive raw details: %s", out.String())
		}
		var hs historySummary
		mustDecodeSingleJSON(t, out.Bytes(), &hs)
		if hs.TotalEvaluations != 3 || hs.Returned != 3 {
			t.Fatalf("expected 3 durable blocked evaluations in history, got %d/%d (%+v)", hs.Returned, hs.TotalEvaluations, hs.Evaluations)
		}
		if len(hs.PersistentFailures) != 1 || hs.PersistentFailures[0].ProjectID != "org:acme/demo-history" {
			t.Fatalf("expected 1 R44 persistent failure with colon-safe project ID, got %+v", hs.PersistentFailures)
		}
		if len(hs.SchedulerGroups) < 2 {
			t.Fatalf("expected >= 2 scheduler groups, got %d", len(hs.SchedulerGroups))
		}
	}
	// Filter by exact candidate + status.
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"history", "--json",
			"--binding-store", roBind,
			"--candidate", reuseOID,
			"--status", string(oath.StatusReviewRequired),
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("filtered oath history expected exit 0, got %d out=%s", code, out.String())
		}
		var hs historySummary
		mustDecodeSingleJSON(t, out.Bytes(), &hs)
		if hs.Returned != 1 || hs.Evaluations[0].CandidateCommit != reuseOID || hs.Evaluations[0].Status != oath.StatusReviewRequired {
			t.Fatalf("unexpected filtered history: %+v", hs)
		}
	}

	// 6. Negative security checks: inside-repo/symlink/0777 --audit-dir, symlink history stores, trailing args.
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", reuseOID,
			"--audit-dir", filepath.Join(repoDir, ".oath-audit-inside"),
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("gate inside-repo --audit-dir expected exit 5, got %d out=%s", code, out.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", reuseOID,
			"--key", verKeyPath,
			"--audit-dir", filepath.Join(repoDir, "inside-audit"),
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("attest inside-repo --audit-dir expected exit 5, got %d out=%s", code, out.String())
		}
	}
	{
		symAudit := filepath.Join(extDir, "sym-audit")
		if err := os.Symlink(auditDir, symAudit); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", reuseOID,
			"--audit-dir", symAudit,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("gate symlink --audit-dir expected exit 5, got %d out=%s", code, out.String())
		}
	}
	{
		worldAudit := filepath.Join(extDir, "world-audit")
		if err := os.Mkdir(worldAudit, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(worldAudit, 0o777); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", reuseOID,
			"--audit-dir", worldAudit,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("gate 0777 --audit-dir expected exit 5, got %d out=%s", code, out.String())
		}
	}
	{
		symBind := filepath.Join(extDir, "sym-bind.json")
		if err := os.Symlink(bindStorePath, symBind); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{"history", "--json", "--binding-store", symBind}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("history symlink --binding-store expected exit 5, got %d out=%s", code, out.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{"history", "--json", "--binding-store", roBind, "extra-arg"}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("history trailing positional arg expected exit 5, got %d out=%s", code, out.String())
		}
	}
	// P2-P0-1: Symlinked ancestor in --audit-dir rejected by gate with exit 5 and writes ZERO files into target!
	{
		realTarget := t.TempDir()
		realSub := filepath.Join(realTarget, "sub")
		if err := os.Mkdir(realSub, 0o700); err != nil {
			t.Fatal(err)
		}
		symAnc := filepath.Join(extDir, "sym-ancestor")
		if err := os.Symlink(realTarget, symAnc); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", failOID,
			"--assignments", absentAssignPath,
			"--outcomes-dir", failOutcomesDir,
			"--audit-dir", filepath.Join(symAnc, "sub"),
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("P2-P0-1 gate symlinked ancestor --audit-dir expected exit 5, got %d out=%s", code, out.String())
		}
		entries, _ := os.ReadDir(realSub)
		if len(entries) != 0 {
			t.Fatalf("P2-P0-1 REGRESSION: gate wrote %d audit files through symlinked ancestor!", len(entries))
		}
	}
	// P2-P1-4: Symlinked binding-store .lock MUST return exit 5 AND emit valid JSON in BOTH Mode B1 and Mode B2!
	for _, m := range []string{"B1", "B2"} {
		lockDir := t.TempDir()
		bsLockPath := filepath.Join(lockDir, "bs.json")
		victim := filepath.Join(lockDir, "victim-lock")
		if err := os.Symlink(victim, bsLockPath+".lock"); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", m, "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", failOID,
			"--assignments", absentAssignPath,
			"--outcomes-dir", failOutcomesDir,
			"--binding-store", bsLockPath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("P2-P1-4 gate mode=%s symlinked binding-store .lock expected exit 5, got %d out=%s err=%s", m, code, out.String(), errBuf.String())
		}
		var sum oath.CLISummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Status != oath.StatusPolicyViolation || sum.Reason != oath.ReasonEscapingSymlinkOrCollision {
			t.Fatalf("P2-P1-4 gate mode=%s unexpected JSON summary: %+v", m, sum)
		}
	}
}

func TestExternalReviewRemediations_Budget_R44CommitDecoupling_VerifiedReuse_ApprovalResume(t *testing.T) {
	if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
		if _, err2 := os.Stat("/bin/bwrap"); err2 != nil {
			t.Skip("bwrap unavailable for Tier-2 end-to-end external review remediation test")
		}
	}

	repoDir := t.TempDir()
	extDir := t.TempDir()
	schedPath := filepath.Join(extDir, "scheduler.json")
	bindStorePath := filepath.Join(extDir, "binding-store.json")
	resultCacheDir := filepath.Join(extDir, "result-cache")

	runGitCmd(t, repoDir, "init", "-b", "main")

	_, verPriv, verPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, verKeyID, _ := receipt.ParseOpenSSHPublicKey(verPubLine)
	verKeyPath := filepath.Join(extDir, "verifier.pem")
	writeEd25519KeyPEM(t, verKeyPath, verPriv)

	_, pubPriv, pubPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, pubKeyID, _ := receipt.ParseOpenSSHPublicKey(pubPubLine)
	pubKeyPath := filepath.Join(extDir, "publisher.pem")
	writeEd25519KeyPEM(t, pubKeyPath, pubPriv)

	pol := oath.Policy{
		SchemaVersion:      oath.SchemaVersionPolicy,
		ProjectID:          "github.com/acme/remediation-check",
		TargetRef:          "refs/heads/main",
		Mode:               oath.ModeEnforced,
		TrustEpoch:         1,
		Salt:               "rem-v2-salt",
		DefaultProfile:     "go-core",
		RequiredProfiles:   []string{"go-core"},
		RequiredVerifiers:  []string{"gotest-tier2"},
		GlobalWorkerBudget: 4, // Deliberately 4 to prove 5+ sequential runs succeed!
		HardFloors: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
		},
		DefaultNewCaseFloor: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
		},
		RequiredReviewQuorum: 1,
	}
	polBytes, _ := json.MarshalIndent(pol, "", "  ")
	invB := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "go-core",
		Platform:      defaultPlatform(),
		Cases: []oath.InventoryCase{{
			ID:         "example.com/rem2/TestUnit",
			Suite:      "example.com/rem2",
			Leaf:       "TestUnit",
			Purpose:    "contract",
			Profile:    "go-core",
			Commitment: pol.HardFloors,
		}},
	}
	invBytes, _ := json.MarshalIndent(invB, "", "  ")
	signersRaw := []byte(fmt.Sprintf("verifier@acme.dev,role=verifier %s\npublisher@acme.dev,role=publisher %s\n", verPubLine, pubPubLine))
	oraclesBytes, _ := json.MarshalIndent([]oath.OracleControl{{
		OracleID:             "orc-rem2",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "assertion_failed",
		ExpectedFailReason:   "assertion_failed",
		PremisesSatisfiable:  true,
	}}, "", "  ")

	writeFile(t, filepath.Join(repoDir, ".oath", "policy.json"), polBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "inventory.json"), invBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "oracles.json"), oraclesBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "allowed_signers"), signersRaw)
	writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/rem2\n\ngo 1.21\n"))
	writeFile(t, filepath.Join(repoDir, "unit_test.go"), []byte("package rem2\nimport \"testing\"\nfunc TestUnit(t *testing.T) {}\n"))
	runGitCmd(t, repoDir, "add", ".")
	runGitCmd(t, repoDir, "commit", "-m", "base B")
	baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// 1. Finding #1: Five sequential passing commits with GlobalWorkerBudget=4 MUST ALL SUCCEED!
	var passCommits []string
	for i := 1; i <= 5; i++ {
		runGitCmd(t, repoDir, "checkout", "-b", fmt.Sprintf("pass-%d", i), baseOID)
		writeFile(t, filepath.Join(repoDir, "unit_test.go"), []byte(fmt.Sprintf("package rem2\nimport \"testing\"\nfunc TestUnit(t *testing.T) { _ = %d }\n", i)))
		runGitCmd(t, repoDir, "add", "unit_test.go")
		runGitCmd(t, repoDir, "commit", "-m", fmt.Sprintf("pass commit %d", i))
		cOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
		passCommits = append(passCommits, cOID)

		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", cOID,
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--out", filepath.Join(extDir, fmt.Sprintf("pass-%d.dsse.json", i)),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("Finding #1 REGRESSION: sequential commit #%d with GlobalWorkerBudget=4 failed: exit=%d out=%s err=%s", i, code, out.String(), errBuf.String())
		}
	}

	// 2. Finding #2 (R44 vs R45):
	//    (a) C_bug1 fails -> C_bug2 (different commit SHA, IDENTICAL tree!) MUST be blocked by R44!
	runGitCmd(t, repoDir, "checkout", "-b", "bug-branch", baseOID)
	writeFile(t, filepath.Join(repoDir, "unit_test.go"), []byte("package rem2\nimport \"testing\"\nfunc TestUnit(t *testing.T) { t.Fatal(\"genuine bug\") }\n"))
	runGitCmd(t, repoDir, "add", "unit_test.go")
	runGitCmd(t, repoDir, "commit", "-m", "bug attempt 1")
	bugOID1 := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// Amend commit message ONLY -> new commit SHA with IDENTICAL tree!
	runGitCmd(t, repoDir, "commit", "--amend", "-m", "bug attempt 2 different commit SHA identical tree")
	bugOID2 := runGitCmd(t, repoDir, "rev-parse", "HEAD")
	if bugOID1 == bugOID2 {
		t.Fatal("expected distinct commit SHAs for bugOID1 vs bugOID2")
	}

	var firstBugRunID string
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", bugOID1,
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("attest bugOID1 expected exit 1, got %d out=%s", code, out.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		firstBugRunID = sum.RunID
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", bugOID2,
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("Finding #2 REGRESSION: identical-tree different-SHA bugOID2 expected exit 1 (R44), got %d out=%s", code, out.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.RunID != firstBugRunID {
			t.Fatalf("Finding #2 REGRESSION: bugOID2 should hit R44 persistent failure from %q (without re-running), got new RunID %q", firstBugRunID, sum.RunID)
		}
	}

	//    (b) R45 Positive Evidence: amending passCommits[0] into passTwinOID (identical tree, different SHA)
	//        MUST NOT reuse passCommits[0]'s cached positive outcome AND pass-1.dsse.json MUST be rejected by gate for passTwinOID!
	runGitCmd(t, repoDir, "checkout", "-b", "pass-twin", passCommits[0])
	runGitCmd(t, repoDir, "commit", "--amend", "-m", "pass twin different commit SHA identical tree")
	passTwinOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")
	if passTwinOID == passCommits[0] {
		t.Fatal("expected distinct commit SHA for passTwinOID")
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passTwinOID,
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--out", filepath.Join(extDir, "pass-twin.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("attest passTwinOID expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Reused {
			t.Fatalf("R45 REGRESSION: positive outcome for %s was reused for distinct commit %s!", passCommits[0], passTwinOID)
		}
	}
	{
		twinBadDir := filepath.Join(extDir, "twin-bad-outcomes")
		if err := os.MkdirAll(twinBadDir, 0o700); err != nil {
			t.Fatal(err)
		}
		rawP1, err := os.ReadFile(filepath.Join(extDir, "pass-1.dsse.json"))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(twinBadDir, "pass-1.dsse.json"), rawP1)
		absentAssign := filepath.Join(extDir, "absent-assign.json")
		writeFile(t, absentAssign, []byte(`{"snapshot_id":"s1","authoritative_lookup":true,"authoritative_absent":true}`))

		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passTwinOID,
			"--assignments", absentAssign,
			"--outcomes-dir", twinBadDir,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("R45 REGRESSION: gate accepted pass-1 outcome for distinct identical-tree commit passTwinOID (got exit %d out=%s)", code, out.String())
		}
	}

	// 3. Finding #4: Approval resumption on EXACT SAME candidate passCommits[0] reuses verified
	//    signed DSSE outcome (reused=true, zero redundant bwrap/go-test!), admits eligible, and lands!
	runGitCmd(t, repoDir, "checkout", "main")
	var approved atomic.Bool
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/remediation-check/pulls/99"):
			_, _ = fmt.Fprintf(w, `{"number":99,"state":"open","merged":false,"user":{"login":"dev"},"head":{"sha":%q,"ref":"pass-1"},"base":{"sha":%q,"ref":"main"},"updated_at":"2027-01-01T12:00:00Z"}`, passCommits[0], baseOID)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/remediation-check/pulls/99/reviews"):
			if approved.Load() {
				_, _ = fmt.Fprintf(w, `[{"id":502,"state":"APPROVED","body":"Ship it","commit_id":%q,"submitted_at":"2027-01-01T12:05:00Z","user":{"login":"publisher@acme.dev"}}]`, passCommits[0])
				return
			}
			_, _ = fmt.Fprintf(w, `[{"id":501,"state":"CHANGES_REQUESTED","body":"Hold","commit_id":%q,"submitted_at":"2027-01-01T12:01:00Z","user":{"login":"publisher@acme.dev"}}]`, passCommits[0])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	// Step A: Gate blocked with review_required on passCommits[0].
	pass1Outcomes := filepath.Join(extDir, "pass1-outcomes")
	if err := os.MkdirAll(pass1Outcomes, 0o700); err != nil {
		t.Fatal(err)
	}
	{
		approved.Store(false)
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--out", filepath.Join(pass1Outcomes, "gotest.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("resumed attest expected exit 0, got %d out=%s", code, out.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if !sum.Reused {
			t.Fatalf("Finding #4 REGRESSION: attest on already-passed commit did NOT reuse verified signed outcome!")
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--outcomes-dir", pass1Outcomes,
			"--github-owner", "acme", "--github-repo", "remediation-check", "--github-pr", "99", "--github-api-url", ghSrv.URL,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitReviewRequired) {
			t.Fatalf("gate before approval expected exit 3, got %d out=%s", code, out.String())
		}
	}

	// Step B: Approval arrives -> attest reuses verified DSSE outcome (reused=true) -> gate eligible -> publish lands!
	resumedDir := filepath.Join(extDir, "resumed-outcomes")
	if err := os.MkdirAll(resumedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	{
		approved.Store(true)
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--out", filepath.Join(resumedDir, "gotest.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("post-approval attest expected exit 0, got %d out=%s", code, out.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if !sum.Reused {
			t.Fatalf("Finding #4 REGRESSION: post-approval attest did NOT reuse verified outcome!")
		}
	}
	receiptPath := filepath.Join(extDir, "resumed-receipt.dsse.json")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--outcomes-dir", resumedDir,
			"--github-owner", "acme", "--github-repo", "remediation-check", "--github-pr", "99", "--github-api-url", ghSrv.URL,
			"--binding-store", bindStorePath,
			"--out-receipt", receiptPath, "--receipt-key", pubKeyPath, "--receipt-key-id", pubKeyID,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("post-approval gate expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"publish", "--json",
			"--repo", repoDir, "--ref", "refs/heads/main",
			"--receipt", receiptPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("publish resumed commit expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if gotHead := runGitCmd(t, repoDir, "rev-parse", "refs/heads/main"); gotHead != passCommits[0] {
			t.Fatalf("refs/heads/main = %s, want %s", gotHead, passCommits[0])
		}
	}

	// Step C: --no-cache MUST bypass reuse (reused=false), AND tampered cache files MUST be rejected and fall back to fresh run!
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--no-cache",
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("--no-cache attest expected exit 0, got %d out=%s", code, out.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Reused {
			t.Fatal("R62 REGRESSION: --no-cache must bypass verified outcome reuse cache!")
		}
	}
	// Tamper every cached .dsse.json file inside resultCacheDir -> must reject tampered cache and execute fresh (reused=false)!
	entries, err := os.ReadDir(resultCacheDir)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected cached entries in %s, err=%v", resultCacheDir, err)
	}
	for _, ent := range entries {
		if strings.HasSuffix(ent.Name(), ".dsse.json") {
			p := filepath.Join(resultCacheDir, ent.Name())
			raw, _ := os.ReadFile(p)
			raw = bytes.Replace(raw, []byte("e"), []byte("E"), 1)
			_ = os.WriteFile(p, raw, 0o600)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--key", verKeyPath, "--key-id", verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", resultCacheDir,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("tampered cache fallback attest expected exit 0, got %d out=%s", code, out.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Reused {
			t.Fatal("SECURITY REGRESSION: attest reused a tampered DSSE cache entry!")
		}
	}
	// Inside-repo and symlinked --result-cache MUST fail closed with exit 5!
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--key", verKeyPath,
			"--result-cache", filepath.Join(repoDir, ".oath-cache-inside"),
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("inside-repo --result-cache expected exit 5, got %d out=%s", code, out.String())
		}
	}
	{
		symCache := filepath.Join(extDir, "sym-result-cache")
		if err := os.Symlink(resultCacheDir, symCache); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", repoDir, "--base", baseOID, "--candidate", passCommits[0],
			"--key", verKeyPath,
			"--result-cache", symCache,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("symlink --result-cache expected exit 5, got %d out=%s", code, out.String())
		}
	}

	// P3-P0-1 Regression: Copying a signed passing DSSE outcome from subset package `./pkg_pass`
	// onto the cache filename for `./...` on a MIXED commit (where `./pkg_fail` FAILS!)
	// MUST BE REJECTED by InvocationDigest inside the signed DSSE payload (exit 1, never reused=true)!
	// And copying a no-claim-map DSSE outcome onto a --claim-map cache filename MUST BE REJECTED
	// by CaseClaimLinks verification inside the signed DSSE payload!
	{
		mixRepo := t.TempDir()
		mixExt := t.TempDir()
		mixCache := filepath.Join(mixExt, "mix-cache")
		runGitCmd(t, mixRepo, "init", "-b", "main")
		polMix := pol
		polMix.ProjectID = "github.com/acme/p3-p0-1"
		polMixBytes, _ := json.MarshalIndent(polMix, "", "  ")
		writeFile(t, filepath.Join(mixRepo, ".oath", "policy.json"), polMixBytes)
		writeFile(t, filepath.Join(mixRepo, ".oath", "allowed_signers"), signersRaw)
		writeFile(t, filepath.Join(mixRepo, "go.mod"), []byte("module example.com/mix\n\ngo 1.21\n"))
		writeFile(t, filepath.Join(mixRepo, "pkg_pass", "pass_test.go"), []byte("package pkg_pass\nimport \"testing\"\nfunc TestPassOnly(t *testing.T) {}\n"))
		writeFile(t, filepath.Join(mixRepo, "pkg_fail", "fail_test.go"), []byte("package pkg_fail\nimport \"testing\"\nfunc TestFailHere(t *testing.T) { t.Fatal(\"boom\") }\n"))
		runGitCmd(t, mixRepo, "add", ".")
		runGitCmd(t, mixRepo, "commit", "-m", "mixed base")
		mixOID := runGitCmd(t, mixRepo, "rev-parse", "HEAD")

		// 1. Run attest on `./pkg_pass` only -> produces valid signed passing DSSE in mixCache (omitting --key-id so canonical derivedKeyID is used, P3-P1-1!).
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json",
				"--repo", mixRepo, "--base", mixOID, "--candidate", mixOID,
				"--key", verKeyPath,
				"--result-cache", mixCache,
				"--", "./pkg_pass",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("P3-P0-1 setup attest ./pkg_pass expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}
		// Copy the cached ./pkg_pass DSSE file onto the deterministic reuse filename for `./...` AND for `--claim-map`!
		cachedEnts, err := os.ReadDir(mixCache)
		if err != nil || len(cachedEnts) != 1 {
			t.Fatalf("expected 1 cached DSSE file in mixCache, got %d err=%v", len(cachedEnts), err)
		}
		signedPassDSSE, err := os.ReadFile(filepath.Join(mixCache, cachedEnts[0].Name()))
		if err != nil {
			t.Fatal(err)
		}
		// Compute target cache key for `./...` and plant the ./pkg_pass DSSE there!
		gpMix, err := gitplumb.New(mixRepo)
		if err != nil {
			t.Fatal(err)
		}
		polLoaded, _, err := loadProtectedPolicy(t.Context(), gpMix, policy.NewEngine(), mixOID, "", oath.ModeEnforced)
		if err != nil {
			t.Fatal(err)
		}
		mixMan, err := gpMix.BuildSourceManifest(t.Context(), mixOID, false, false)
		if err != nil {
			t.Fatal(err)
		}
		mixSpec := computeSpecDigest(policy.NewEngine(), polLoaded, mixMan)
		allKey := computeAttestReuseKey(polLoaded, mixOID, mixMan, mixSpec, "gotest-tier2", "go-core", "contract", "protected_blackbox", "", verPriv, []string{"./..."}, nil, nil, map[string][]string{})
		writeFile(t, filepath.Join(mixCache, allKey+".dsse.json"), signedPassDSSE)

		// Run attest on `./...` -> MUST REJECT replayed ./pkg_pass cache file via InvocationDigest and fail (exit 1)!
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json",
				"--repo", mixRepo, "--base", mixOID, "--candidate", mixOID,
				"--key", verKeyPath,
				"--result-cache", mixCache,
				"--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitFailed) {
				t.Fatalf("P3-P0-1 REGRESSION: replayed ./pkg_pass DSSE bypassed failing ./pkg_fail on ./...! exit=%d out=%s err=%s", code, out.String(), errBuf.String())
			}
		}

		// 2. Plant no-claim-map ./pkg_pass DSSE onto `--claim-map` cache filename -> MUST REJECT via CaseClaimLinks and run fresh (reused=false) emitting the real CaseClaimLink!
		cmPath := filepath.Join(mixExt, "mix-claims.json")
		writeFile(t, cmPath, []byte(`{"example.com/mix/pkg_pass/TestPassOnly":["CLAIM-P3-1"]}`))
		claimKey := computeAttestReuseKey(polLoaded, mixOID, mixMan, mixSpec, "gotest-tier2", "go-core", "contract", "protected_blackbox", "", verPriv, []string{"./pkg_pass"}, nil, nil, map[string][]string{"example.com/mix/pkg_pass/TestPassOnly": {"CLAIM-P3-1"}})
		writeFile(t, filepath.Join(mixCache, claimKey+".dsse.json"), signedPassDSSE)
		claimOutPath := filepath.Join(mixExt, "claim-out.dsse.json")
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json",
				"--repo", mixRepo, "--base", mixOID, "--candidate", mixOID,
				"--key", verKeyPath,
				"--claim-map", cmPath,
				"--result-cache", mixCache,
				"--out", claimOutPath,
				"--", "./pkg_pass",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("P3-P0-1 claim-map fallback attest expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum attestSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			if sum.Reused {
				t.Fatal("P3-P0-1 REGRESSION: attest reused no-claim-map DSSE when --claim-map was requested!")
			}
			// Second run with the SAME --claim-map MUST now hit the newly stored claim-verified cache (reused=true)!
			out.Reset()
			errBuf.Reset()
			code2 := run([]string{
				"attest", "--json",
				"--repo", mixRepo, "--base", mixOID, "--candidate", mixOID,
				"--key", verKeyPath,
				"--claim-map", cmPath,
				"--result-cache", mixCache,
				"--out", claimOutPath,
				"--", "./pkg_pass",
			}, nil, &out, &errBuf)
			if code2 != int(oath.ExitSuccess) {
				t.Fatalf("P3-P0-1 warm claim-map attest expected exit 0, got %d out=%s", code2, out.String())
			}
			var sum2 attestSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum2)
			if !sum2.Reused {
				t.Fatalf("expected warm claim-map attest to reuse verified outcome, got %+v", sum2)
			}
		}
	}
}
