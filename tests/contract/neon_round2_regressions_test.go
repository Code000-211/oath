package contract_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/pkg/oath"
)

// TestNeonRound2SecurityRegressions directly tests every single residual P0, P1, and P2
// finding from Neon's re-verification audit, including live compiled-binary probes against
// `git oath gate --mode B2 --json`!
func TestNeonRound2SecurityRegressions(t *testing.T) {
	t.Run("P0-R1_ExpectedScopeMissingCaseAndPartitionBlocked", func(t *testing.T) {
		e := newTestEnv(t)
		specDigest := sha256Hex([]byte("spec-v1"))
		base := commitFiles(t, e.repoDir, "base", map[string]string{"a.go": "package a\n"})
		cand := commitFiles(t, e.repoDir, "cand", map[string]string{"a.go": "package a\n// ok\n"})
		m := e.makeManifest(cand)
		d := e.makeDiff(base, cand)
		inv := e.defaultInventory("example.com/pkg/TestA")
		out := e.makeImplOutcome("run-p0r1", cand, m, specDigest, e.passingObs("example.com/pkg/TestA"))
		// Outcome declares extra missing case & missing partition in ExpectedScope!
		out.Implementation.ExpectedScope = []string{
			"example.com/pkg/TestA",
			"example.com/pkg/TestCriticalMissing",
			"example.com/pkg/partition2",
		}
		res := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, out))
		assertGateStatus(t, res, oath.StatusInconclusive, oath.ReasonIncompleteExecution)
	})

	t.Run("P0-R4_EmptyVerifiedWaiverSignersFailsClosed", func(t *testing.T) {
		e := newTestEnv(t)
		specDigest := sha256Hex([]byte("spec-v1"))
		base := commitFiles(t, e.repoDir, "base", map[string]string{"go.work": "go 1.24\n"})
		cand := commitFiles(t, e.repoDir, "cand", map[string]string{"go.work": "go 1.25\n"})
		m := e.makeManifest(cand)
		d := e.makeDiff(base, cand)
		diffRes, _ := e.polEngine.ClassifyDiff(e.pol, d, m)
		w := e.makeValidWaiver(base, cand, m.TreeOID, diffRes.DiffDigest, specDigest, specDigest, diffRes.ControlPathsTouched)

		// Direct ValidateWaiverCryptoContext with nil verifiedSigners MUST fail closed!
		if err := receipt.ValidateWaiverCryptoContext(w, e.pol, base, cand, m.TreeOID, diffRes.DiffDigest, specDigest, specDigest, e.pol.Digest, nil, e.now); err == nil {
			t.Fatal("P0-R4 regression: nil verifiedSigners must fail closed")
		}
		// Direct gate.Evaluator with nil VerifiedWaiverSigners MUST NOT accept waiver!
		inv := e.defaultInventory("pkg/TestW")
		out := e.makeImplOutcome("run-p0r4", cand, m, specDigest, e.passingObs("pkg/TestW"))
		in := e.baseGateInput(base, cand, specDigest, m, d, inv, out)
		in.Waivers = []*oath.Waiver{w}
		in.VerifiedWaiverSigners = nil
		assertGateStatus(t, e.evaluator.Evaluate(in), oath.StatusReviewRequired, oath.ReasonWaiverInvalid)
	})

	t.Run("P1-R1_StrongerSignedRequirementsAndRenamedCaseEnforced", func(t *testing.T) {
		e := newTestEnv(t)
		specDigest := sha256Hex([]byte("spec-v1"))
		base := commitFiles(t, e.repoDir, "base", map[string]string{"a.go": "package a\n"})
		cand := commitFiles(t, e.repoDir, "cand", map[string]string{"a.go": "package a\n// v2\n"})
		m := e.makeManifest(cand)
		d := e.makeDiff(base, cand)

		// AcceptedInventory has weaker Tier2/bound=1, while SignedRequirements demands bound=50!
		accInv := e.defaultInventory("pkg/TestOld")
		sigInv := e.defaultInventory("pkg/TestOld")
		sigInv.Cases[0].Commitment.MinBound = 50

		// Case is ALSO renamed TestOld -> TestNew!
		out := e.makeImplOutcome("run-p1r1", cand, m, specDigest, e.passingObs("pkg/TestNew"))
		out.Bounds = 10 // satisfies HardFloors (1) and AcceptedInventory (1), violates SignedRequirements (50)!
		in := e.baseGateInput(base, cand, specDigest, m, d, accInv, out)
		in.SignedRequirements = sigInv
		in.AuthorizedRenames = map[string]string{"pkg/TestOld": "pkg/TestNew"}
		res := e.evaluator.Evaluate(in)
		if res.Status == oath.StatusEligible {
			t.Fatal("P1-R1 regression: stronger SignedRequirements commitment on renamed case MUST block bound=10")
		}
	})

	t.Run("P1-R2_ToolchainAndProofFormatNotEchoedTautologically", func(t *testing.T) {
		e := newTestEnv(t)
		specDigest := sha256Hex([]byte("spec-v1"))
		base := commitFiles(t, e.repoDir, "base", map[string]string{"a.go": "package a\n"})
		cand := commitFiles(t, e.repoDir, "cand", map[string]string{"a.go": "package a\n// v2\n"})
		m := e.makeManifest(cand)
		d := e.makeDiff(base, cand)
		e.pol.HardFloors.ToolchainConstraint = "go1.27.5"
		inv := e.defaultInventory("pkg/TestTC")
		inv.Cases[0].Commitment.ToolchainConstraint = "go1.27.5"

		// Outcome WITHOUT attested ToolchainConstraint MUST fail!
		outMissing := e.makeImplOutcome("run-p1r2-miss", cand, m, specDigest, e.passingObs("pkg/TestTC"))
		if res := e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, outMissing)); res.Status == oath.StatusEligible {
			t.Fatal("P1-R2 regression: missing ToolchainConstraint on outcome must fail constrained policy")
		}
		// Outcome WITH matching ToolchainConstraint passes!
		outMatch := e.makeImplOutcome("run-p1r2-ok", cand, m, specDigest, e.passingObs("pkg/TestTC"))
		outMatch.ToolchainConstraint = "go1.27.5"
		assertGateStatus(t, e.evaluator.Evaluate(e.baseGateInput(base, cand, specDigest, m, d, inv, outMatch)), oath.StatusEligible, oath.ReasonOK)
	})

	t.Run("P1-R3_AssignmentApprovalProofCryptographicVerification", func(t *testing.T) {
		e := newTestEnv(t)
		key := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-crypto"}
		rec := e.makeApprovedAssignment(key, "spec", 1, nil, "ev-c1", sha256Hex([]byte("p")), sha256Hex([]byte("n")), "fake-unverified-string", e.now)

		// Fake string fails cryptographic verification!
		if err := review.VerifyAssignmentApprovalProof(rec, []oath.SignerIdentity{e.maintID}, e.now); err == nil {
			t.Fatal("P1-R3 regression: unverified string AuthorizationProof must be rejected")
		}

		// Real SSHSIG over AssignmentApprovalPayload by maintainer verifies!
		payload, err := review.AssignmentApprovalPayload(rec)
		if err != nil {
			t.Fatal(err)
		}
		sigPEM, err := receipt.SignSSHSIG(e.maintPriv, oath.SSHSIGNamespaceApproval, payload)
		if err != nil {
			t.Fatal(err)
		}
		rec.AuthorizationProof = string(sigPEM)
		if err := review.VerifyAssignmentApprovalProof(rec, []oath.SignerIdentity{e.maintID}, e.now); err != nil {
			t.Fatalf("valid SSHSIG AuthorizationProof rejected: %v", err)
		}

		// Revoked maintainer key fails!
		revMaint := e.maintID
		revMaint.Revoked = true
		if err := review.VerifyAssignmentApprovalProof(rec, []oath.SignerIdentity{e.maintID, revMaint}, e.now); err == nil {
			t.Fatal("P1-R3 regression: revoked maintainer key must be rejected")
		}
	})

	t.Run("P1-R4_PublisherRejectsAlreadyConsumedWaiverPrePublish", func(t *testing.T) {
		e := newTestEnv(t)
		base := commitFiles(t, e.repoDir, "base", map[string]string{"p.go": "package p\n"})
		cand := commitFiles(t, e.repoDir, "cand", map[string]string{"p.go": "package p\n// v2\n"})
		runGit(t, e.repoDir, "update-ref", testTargetRef, base)
		bStore, err := publish.NewBindingStore(filepath.Join(t.TempDir(), "b-p1r4.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := bStore.MarkWaiverConsumed("waiver-once"); err != nil {
			t.Fatal(err)
		}
		pub := publish.NewPublisher(e.git, bStore, e.pol.TrustEpoch)
		view := e.makeView(base, "")
		rec, _ := e.makeCompleteAdmissionReceipt(base, cand, view, sha256Hex([]byte("spec")))
		rec.WaiverRefs = []string{"waiver-once"}
		recDigest, _ := receipt.SHA256Canonical(rec)
		res, err := pub.PublishTransition(context.Background(), testTargetRef, rec, recDigest, view, e.pol.TrustEpoch, e.now)
		if err == nil || res.Status != oath.StatusPolicyViolation || res.ReasonCode != oath.ReasonWaiverAlreadyConsumed {
			t.Fatalf("P1-R4 regression: PublishTransition must reject already-consumed waiver pre-publish: %+v err=%v", res, err)
		}
	})

	t.Run("P2-R1_SingleKeyTwoPrincipalsCannotSatisfyQuorum2", func(t *testing.T) {
		_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatal(err)
		}
		// Misconfigured allowed_signers gives the SAME key to alice AND bob!
		allowed, err := receipt.ParseAllowedSigners([]byte(
			"alice@oath.dev role=maintainer " + pubLine + "\n" +
				"bob@oath.dev role=maintainer " + pubLine + "\n",
		))
		if err != nil {
			t.Fatal(err)
		}
		stmt := &oath.InTotoStatement{
			Type:          oath.InTotoStatementTypeV1,
			Subject:       []oath.InTotoSubject{{Name: "w", Digest: map[string]string{"sha256": sha256Hex([]byte("w"))}}},
			PredicateType: oath.PredicateTypeWaiver,
			Predicate:     json.RawMessage(`{"ok":true}`),
		}
		env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceWaiver, "", priv)
		if err != nil {
			t.Fatal(err)
		}
		_ = receipt.AddStatementSignature(env, oath.SSHSIGNamespaceWaiver, "", priv)
		if _, _, err := receipt.VerifyEnvelopeQuorum(env, oath.SSHSIGNamespaceWaiver, allowed, []string{"maintainer"}, 2, time.Now().UTC()); err == nil {
			t.Fatal("P2-R1 regression: same private key listed under two principals must NOT satisfy quorum=2")
		}
	})

	t.Run("P2-R2_HardFloorAndCrossJobCodesStrippedEvenWhenNotHidden", func(t *testing.T) {
		for _, rc := range []string{oath.ReasonHardFloorViolation, oath.ReasonCrossJobImportUnsupported} {
			san := receipt.SanitizePeerFinding(oath.DiagnosticFinding{
				ReasonCode:     rc,
				CaseID:         "secret-case",
				Path:           ".oath/policy.json",
				Counterexample: "secret",
			}, false)
			if san.CaseID != "" || san.Path != "" || san.Counterexample != "" {
				t.Fatalf("P2-R2 regression: %s leaked fields: %+v", rc, san)
			}
		}
	})

	t.Run("LIVE_CLI_Probes_A_B_C_D3_And_UnsignedAssignment_AllBlocked", func(t *testing.T) {
		binDir, _ := buildOathCLI(t)
		e := newTestEnv(t)

		writeFile(t, e.repoDir, "go.mod", []byte("module example.com/r2\n\ngo 1.21\n"))
		writeFile(t, e.repoDir, "calc.go", []byte("package r2\nfunc Add(a, b int) int { return a + b }\n"))
		writeFile(t, e.repoDir, ".oath/spec-chain/spec.md", []byte("# Spec v1\n"))
		polBytes, _ := json.Marshal(e.pol)
		writeFile(t, e.repoDir, ".oath/policy.json", polBytes)
		allowedLine := e.verifierID.Principal + " role=verifier " + e.verifierLine + "\n" +
			e.maintID.Principal + " role=maintainer " + e.maintLine + "\n"
		writeFile(t, e.repoDir, ".oath/allowed_signers", []byte(allowedLine))
		oraclesBytes, _ := json.Marshal([]oath.OracleControl{{
			OracleID:             "oracle-r2",
			GoodWitnessPassed:    true,
			BadVariantPassed:     false,
			BadVariantFailReason: "wrong",
			ExpectedFailReason:   "wrong",
			PremisesSatisfiable:  true,
		}})
		writeFile(t, e.repoDir, ".oath/oracles.json", oraclesBytes)
		runGit(t, e.repoDir, "add", ".")
		runGit(t, e.repoDir, "commit", "-m", "base")
		base := runGit(t, e.repoDir, "rev-parse", "HEAD")
		runGit(t, e.repoDir, "update-ref", testTargetRef, base)

		snapPath := filepath.Join(t.TempDir(), "abs.json")
		snapBytes, _ := json.Marshal(oath.AssignmentSnapshot{SnapshotID: "s1", AuthoritativeLookup: true, AuthoritativeAbsent: true})
		_ = os.WriteFile(snapPath, snapBytes, 0o600)
		invPath := filepath.Join(t.TempDir(), "inv.json")
		invBytes, _ := json.Marshal(e.defaultInventory("example.com/r2/TestAdd"))
		_ = os.WriteFile(invPath, invBytes, 0o600)

		signOutcomeDir := func(out *oath.VerifierOutcome, m *oath.SourceManifest) string {
			pred, _ := json.Marshal(out)
			stmt := &oath.InTotoStatement{
				Type:          oath.InTotoStatementTypeV1,
				Subject:       []oath.InTotoSubject{{Name: "manifest", Digest: map[string]string{"sha256": m.Digest}}},
				PredicateType: oath.PredicateTypeVerifierOutcome,
				Predicate:     pred,
			}
			env := e.signStatementDSSE(stmt, oath.SSHSIGNamespaceVerifier, e.verifierID, e.verifierPriv)
			dir := t.TempDir()
			b, _ := json.Marshal(env)
			_ = os.WriteFile(filepath.Join(dir, "o.json"), b, 0o600)
			return dir
		}

		// NEW-PROBE-A (P0-R1): Outcome omits case/partition declared in ExpectedScope -> BLOCKED!
		candA := commitFiles(t, e.repoDir, "candA", map[string]string{"calc.go": "package r2\nfunc Add(a, b int) int { return a + b + 0 }\n"})
		runGit(t, e.repoDir, "update-ref", testTargetRef, base)
		mA := e.makeManifest(candA)
		specA := computeSpecDigestFromManifest(e.polEngine, e.pol, mA)
		outA := e.makeImplOutcome("run-probe-a", candA, mA, specA, e.passingObs("example.com/r2/TestAdd"))
		outA.Implementation.ExpectedScope = []string{"example.com/r2/TestAdd", "example.com/r2/TestMissing", "example.com/r2/part2"}
		code, stdout, _ := runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
			"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candA,
			"--inventory", invPath, "--assignments", snapPath, "--outcomes-dir", signOutcomeDir(outA, mA))
		if code == int(oath.ExitSuccess) {
			t.Fatalf("NEW-PROBE-A REGRESSION (P0-R1): missing ExpectedScope case passed B2! stdout=%s", string(stdout))
		}

		// NEW-PROBE-B (P0-R2): Intra-zone symlink .oath/policy.json -> spec-chain/weak.json -> BLOCKED (exit 5)!
		runGit(t, e.repoDir, "reset", "--hard", base)
		writeFile(t, e.repoDir, ".oath/spec-chain/weak.json", []byte(`{"weak":true}`))
		_ = os.Remove(filepath.Join(e.repoDir, ".oath", "policy.json"))
		if err := os.Symlink("spec-chain/weak.json", filepath.Join(e.repoDir, ".oath", "policy.json")); err != nil {
			t.Fatal(err)
		}
		runGit(t, e.repoDir, "add", ".oath/spec-chain/weak.json", ".oath/policy.json")
		runGit(t, e.repoDir, "commit", "-m", "symlink policy")
		candB := runGit(t, e.repoDir, "rev-parse", "HEAD")
		runGit(t, e.repoDir, "update-ref", testTargetRef, base)
		code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
			"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candB,
			"--inventory", invPath, "--assignments", snapPath)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("NEW-PROBE-B REGRESSION (P0-R2): intra-zone policy symlink expected exit=5, got %d stdout=%s", code, string(stdout))
		}

		// NEW-PROBE-C (P0-R2): Candidate deletes .oath/policy.json -> BLOCKED (exit 5)!
		runGit(t, e.repoDir, "reset", "--hard", base)
		runGit(t, e.repoDir, "rm", ".oath/policy.json")
		runGit(t, e.repoDir, "commit", "-m", "delete policy")
		candC := runGit(t, e.repoDir, "rev-parse", "HEAD")
		runGit(t, e.repoDir, "update-ref", testTargetRef, base)
		code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
			"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candC,
			"--inventory", invPath, "--assignments", snapPath)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("NEW-PROBE-C REGRESSION (P0-R2): deleted policy expected exit=5, got %d stdout=%s", code, string(stdout))
		}

		// NEW-PROBE-D3 (P0-R3): External symlink pointing to candidate fake oracles file in Mode B2 -> BLOCKED (exit 5)!
		runGit(t, e.repoDir, "reset", "--hard", base)
		runGit(t, e.repoDir, "rm", ".oath/oracles.json")
		runGit(t, e.repoDir, "commit", "-m", "base without oracles")
		baseNoOracle := runGit(t, e.repoDir, "rev-parse", "HEAD")
		runGit(t, e.repoDir, "update-ref", testTargetRef, baseNoOracle)
		candD := commitFiles(t, e.repoDir, "cand with fake oracles", map[string]string{
			"cand_fake_oracles.json": string(oraclesBytes),
		})
		runGit(t, e.repoDir, "update-ref", testTargetRef, baseNoOracle)
		symOracles := filepath.Join(t.TempDir(), "sym_oracles.json")
		if err := os.Symlink(filepath.Join(e.repoDir, "cand_fake_oracles.json"), symOracles); err != nil {
			t.Fatal(err)
		}
		mD := e.makeManifest(candD)
		specD := computeSpecDigestFromManifest(e.polEngine, e.pol, mD)
		outD := e.makeImplOutcome("run-probe-d", candD, mD, specD, e.passingObs("example.com/r2/TestAdd"))
		code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
			"--repo", e.repoDir, "--ref", testTargetRef, "--base", baseNoOracle, "--candidate", candD,
			"--inventory", invPath, "--assignments", snapPath, "--outcomes-dir", signOutcomeDir(outD, mD),
			"--oracles", symOracles)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("NEW-PROBE-D3 REGRESSION (P0-R3): symlinked --oracles in B2 expected exit=5, got %d stdout=%s", code, string(stdout))
		}

		// P1-R3 LIVE: Unverified string AuthorizationProof in B2 --assignments MUST BE REJECTED (exit 5)!
		runGit(t, e.repoDir, "reset", "--hard", base)
		runGit(t, e.repoDir, "update-ref", testTargetRef, base)
		candSpec := commitFiles(t, e.repoDir, "spec v2", map[string]string{".oath/spec-chain/spec.md": "# Spec v2\n"})
		runGit(t, e.repoDir, "update-ref", testTargetRef, base)
		mBase := e.makeManifest(base)
		mSpec := e.makeManifest(candSpec)
		parentSp := computeSpecDigestFromManifest(e.polEngine, e.pol, mBase)
		newSp := computeSpecDigestFromManifest(e.polEngine, e.pol, mSpec)
		aKey := oath.AssignmentKey{Provider: "github", ProjectID: testProjectID, TargetRef: testTargetRef, ChangeID: "PR-r3"}
		fakeAppr := e.makeApprovedAssignment(aKey, ".oath/spec-chain/spec.md", 1, nil, "ev-fake", parentSp, newSp, "unverified-string-proof", time.Now().UTC())
		fakeSnapPath := filepath.Join(t.TempDir(), "fake-appr.json")
		fakeSnapBytes, _ := json.Marshal(oath.AssignmentSnapshot{SnapshotID: "sf", AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{fakeAppr}})
		_ = os.WriteFile(fakeSnapPath, fakeSnapBytes, 0o600)
		outSp := e.makeImplOutcome("run-probe-sp", candSpec, mSpec, newSp, e.passingObs("example.com/r2/TestAdd"))
		code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
			"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candSpec,
			"--inventory", invPath, "--assignments", fakeSnapPath, "--outcomes-dir", signOutcomeDir(outSp, mSpec))
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("P1-R3 REGRESSION: unverified AuthorizationProof in B2 expected exit=5, got %d stdout=%s", code, string(stdout))
		}
	})
}
