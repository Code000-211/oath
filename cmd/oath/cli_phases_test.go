package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/formal/lean"
	"github.com/Code000-211/oath/internal/formal/smt"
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

	signersRaw := []byte("verifier@example.com,role=verifier " + verPubLine + "\n")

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
	}, nil, &gateOut, &gateErr)
	if gateCode != int(oath.ExitSuccess) {
		t.Fatalf("gate B2 failed: exit=%d stdout=%s stderr=%s", gateCode, gateOut.String(), gateErr.String())
	}
	var gateSum oath.CLISummary
	mustDecodeSingleJSON(t, gateOut.Bytes(), &gateSum)
	if gateSum.Status != oath.StatusEligible {
		t.Fatalf("gate B2 status=%s reason=%s (want eligible)", gateSum.Status, gateSum.Reason)
	}

	// Reject non-refs/heads/* --ledger-ref before pushing.
	storePath := filepath.Join(extDir, "bindings.json")
	{
		var pubOut, pubErr bytes.Buffer
		badCode := run([]string{
			"publish", "--json",
			"--repo", repoDir,
			"--receipt", receiptPath,
			"--binding-store", storePath,
			"--atomic-push",
			"--remote", bareRemote,
			"--ledger-ref", "refs/oath/ledger",
		}, nil, &pubOut, &pubErr)
		if badCode != int(oath.ExitPolicyViolation) {
			t.Fatalf("expected exit 5 for bad --ledger-ref, got %d (stdout=%s stderr=%s)", badCode, pubOut.String(), pubErr.String())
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
				Now:               time.Now().UTC(),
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
