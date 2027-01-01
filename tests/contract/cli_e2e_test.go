package contract_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func buildOathCLI(t *testing.T) (binDir, oathBin string) {
	t.Helper()
	binDir = t.TempDir()
	oathBin = filepath.Join(binDir, "oath")
	cmd := exec.Command("go", "build", "-o", oathBin, "../../cmd/oath")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/oath failed: %v\n%s", err, string(out))
	}
	linkPath := filepath.Join(binDir, "git-oath")
	if err := os.Symlink(oathBin, linkPath); err != nil {
		t.Fatalf("symlink git-oath: %v", err)
	}
	return binDir, oathBin
}

func runGitOath(t *testing.T, binDir, workDir string, args ...string) (int, []byte, string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"oath"}, args...)...)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if ok := errorAsExit(err, &exitErr); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("exec git oath %s: %v", strings.Join(args, " "), err)
		}
	}
	return code, stdout.Bytes(), stderr.String()
}

func errorAsExit(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func assertPureJSON(t *testing.T, stdout []byte) map[string]any {
	t.Helper()
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		t.Fatalf("stdout is not a single JSON object:\n%s", string(stdout))
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("stdout invalid JSON: %v\n%s", err, string(stdout))
	}
	if err := receipt.RejectDuplicateKeys(trimmed); err != nil {
		t.Fatalf("stdout JSON contains duplicate keys: %v", err)
	}
	return m
}

func TestCLIE2E_ProbeInitCheckGateExitCodesAndJSONPurity(t *testing.T) {
	binDir, _ := buildOathCLI(t)
	e := newTestEnv(t)

	// Prepare a real Go repo with policy, allowed_signers, spec-chain, and qualified .oath/oracles.json on protected base B.
	writeFile(t, e.repoDir, "go.mod", []byte("module example.com/cli\n\ngo 1.21\n"))
	writeFile(t, e.repoDir, "calc.go", []byte("package cli\nfunc Add(a, b int) int { return a + b }\n"))
	writeFile(t, e.repoDir, "calc_test.go", []byte("package cli\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1,2)!=3 { t.Fatal() } }\n"))
	writeFile(t, e.repoDir, ".oath/spec-chain/spec.md", []byte("# Add Spec v1\n"))
	polBytes, _ := json.Marshal(e.pol)
	writeFile(t, e.repoDir, ".oath/policy.json", polBytes)
	allowedLine := e.verifierID.Principal + " role=verifier " + e.verifierLine + "\n" +
		e.maintID.Principal + " role=maintainer " + e.maintLine + "\n"
	writeFile(t, e.repoDir, ".oath/allowed_signers", []byte(allowedLine))
	oraclesBytes, _ := json.Marshal([]oath.OracleControl{{
		OracleID:             "oracle-cli",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "wrong_sum",
		ExpectedFailReason:   "wrong_sum",
		PremisesSatisfiable:  true,
	}})
	writeFile(t, e.repoDir, ".oath/oracles.json", oraclesBytes)
	runGit(t, e.repoDir, "add", ".")
	runGit(t, e.repoDir, "commit", "-m", "base")
	base := runGit(t, e.repoDir, "rev-parse", "HEAD")
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)

	// Authoritative-absence assignment snapshot for ordinary B2 evaluations.
	snapPath := filepath.Join(t.TempDir(), "assignments-absent.json")
	snapBytes, _ := json.Marshal(oath.AssignmentSnapshot{
		SnapshotID:          "cli-abs-1",
		AuthoritativeLookup: true,
		AuthoritativeAbsent: true,
	})
	if err := os.WriteFile(snapPath, snapBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. git oath probe --json -> exit 0, pure JSON.
	code, stdout, stderr := runGitOath(t, binDir, e.repoDir, "probe", "--json", "--repo", e.repoDir, "--ref", testTargetRef)
	if code != int(oath.ExitSuccess) {
		t.Fatalf("probe exit=%d want 0 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	probeObj := assertPureJSON(t, stdout)
	if probeObj["scope"] != "probe" {
		t.Fatalf("unexpected probe scope: %+v", probeObj)
	}

	// 2. git oath init --json -> exit 0, trust_granted=false, hooks_installed=false; overwrite -> exit 5.
	initOut := filepath.Join(t.TempDir(), "starter-policy.json")
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "init", "--json", "--repo", e.repoDir, "--out", initOut)
	if code != int(oath.ExitSuccess) {
		t.Fatalf("init exit=%d want 0 stderr=%s", code, stderr)
	}
	initObj := assertPureJSON(t, stdout)
	if initObj["trust_granted"] != false || initObj["hooks_installed"] != false {
		t.Fatalf("init must not grant trust or install hooks: %+v", initObj)
	}
	code, stdout, _ = runGitOath(t, binDir, e.repoDir, "init", "--json", "--repo", e.repoDir, "--out", initOut)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("init overwrite exit=%d want 5 stdout=%s", code, string(stdout))
	}
	_ = assertPureJSON(t, stdout)

	// 3. git oath check --json on ordinary passing change -> exit 0.
	candOK := commitFiles(t, e.repoDir, "ordinary ok", map[string]string{
		"calc.go": "package cli\nfunc Add(a, b int) int { return a + b + 0 }\n",
	})
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "check", "--json", "--repo", e.repoDir, "--base", base, "--candidate", candOK, "./...")
	if code != int(oath.ExitSuccess) {
		t.Fatalf("check ok exit=%d want 0 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	_ = assertPureJSON(t, stdout)

	// 4. git oath gate --json with --live-head staleness -> exit 4 (stale).
	otherHead := commitFiles(t, e.repoDir, "advance head", map[string]string{
		"other.go": "package cli\n",
	})
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candOK, "--live-head", otherHead)
	if code != int(oath.ExitStale) {
		t.Fatalf("gate stale exit=%d want 4 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	staleObj := assertPureJSON(t, stdout)
	if staleObj["status"] != string(oath.StatusStale) {
		t.Fatalf("expected stale status, got %+v", staleObj)
	}

	// 5. git oath check --json on failing Go test -> exit 1.
	runGit(t, e.repoDir, "reset", "--hard", base)
	candFail := commitFiles(t, e.repoDir, "break add", map[string]string{
		"calc.go": "package cli\nfunc Add(a, b int) int { return a - b }\n",
	})
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "check", "--json", "--repo", e.repoDir, "--base", base, "--candidate", candFail, "./...")
	if code != int(oath.ExitFailed) {
		t.Fatalf("check fail exit=%d want 1 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	_ = assertPureJSON(t, stdout)

	// 6. git oath check & gate on control change (go.work) -> exit 3 (review_required),
	//    and omitting --assignments in B2 returns exit 2 (inconclusive / assignment_missing per R38).
	runGit(t, e.repoDir, "reset", "--hard", base)
	candCtrl := commitFiles(t, e.repoDir, "touch go.work", map[string]string{
		"go.work": "go 1.24\nuse .\n",
	})
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "check", "--json", "--repo", e.repoDir, "--base", base, "--candidate", candCtrl)
	if code != int(oath.ExitReviewRequired) {
		t.Fatalf("check control exit=%d want 3 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	_ = assertPureJSON(t, stdout)
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candCtrl)
	if code != int(oath.ExitIncomplete) {
		t.Fatalf("gate without --assignments exit=%d want 2 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	_ = assertPureJSON(t, stdout)
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candCtrl,
		"--assignments", snapPath)
	if code != int(oath.ExitReviewRequired) {
		t.Fatalf("gate control exit=%d want 3 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	_ = assertPureJSON(t, stdout)

	// 7. git oath check & gate on prohibited file (conftest.py) -> exit 5 (policy_violation).
	runGit(t, e.repoDir, "reset", "--hard", base)
	candViol := commitFiles(t, e.repoDir, "add conftest.py", map[string]string{
		"conftest.py": "import os\n",
	})
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "check", "--json", "--repo", e.repoDir, "--base", base, "--candidate", candViol)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("check violation exit=%d want 5 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	_ = assertPureJSON(t, stdout)
	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candViol)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("gate violation exit=%d want 5 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	_ = assertPureJSON(t, stdout)

	// 8. git oath gate --json B2 eligible with properly bound DSSE VerifierOutcome (NO --allowed-signers override,
	//    exact manifest subject digest, exact spec digest, protected .oath/oracles.json on B) -> exit 0!
	runGit(t, e.repoDir, "reset", "--hard", base)
	candGood := commitFiles(t, e.repoDir, "ordinary good", map[string]string{
		"calc.go": "package cli\nfunc Add(a, b int) int { return 0 + a + b }\n",
	})
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)
	m := e.makeManifest(candGood)
	specDigest := computeSpecDigestFromManifest(e.polEngine, e.pol, m)
	inv := e.defaultInventory("example.com/cli/TestAdd")
	invPath := filepath.Join(t.TempDir(), "inv.json")
	invBytes, _ := json.Marshal(inv)
	if err := os.WriteFile(invPath, invBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out := e.makeImplOutcome("run-cli-ok", candGood, m, specDigest, e.passingObs("example.com/cli/TestAdd"))
	predBytes, _ := json.Marshal(out)
	stmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: "manifest", Digest: map[string]string{"sha256": m.Digest}}},
		PredicateType: oath.PredicateTypeVerifierOutcome,
		Predicate:     predBytes,
	}
	dsseEnv := e.signStatementDSSE(stmt, oath.SSHSIGNamespaceVerifier, e.verifierID, e.verifierPriv)
	outcomesDir := t.TempDir()
	envBytes, _ := json.Marshal(dsseEnv)
	if err := os.WriteFile(filepath.Join(outcomesDir, "outcome.json"), envBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	receiptOut := filepath.Join(t.TempDir(), "receipt.json")

	code, stdout, stderr = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candGood,
		"--inventory", invPath, "--assignments", snapPath, "--outcomes-dir", outcomesDir,
		"--out-receipt", receiptOut)
	if code != int(oath.ExitSuccess) {
		t.Fatalf("gate B2 eligible exit=%d want 0 stderr=%s stdout=%s", code, stderr, string(stdout))
	}
	okObj := assertPureJSON(t, stdout)
	if okObj["status"] != string(oath.StatusEligible) {
		t.Fatalf("expected eligible status, got %+v", okObj)
	}
	rawRec, err := os.ReadFile(receiptOut)
	if err != nil {
		t.Fatalf("read emitted receipt: %v", err)
	}
	if _, err := receipt.ValidateAdmissionReceipt(rawRec); err != nil {
		t.Fatalf("emitted --out-receipt failed ValidateAdmissionReceipt: %v", err)
	}

	// =========================================================================
	// LIVE EXPLOIT REGRESSION HARNESS (reproducing all 4 Neon P0 exploits!)
	// =========================================================================

	// EXPLOIT 1 (P0-02, P0-03, P0-04, P0-06): Combined case-insensitive dup keys + zero tests +
	// assurance downgrade + wrong subject/spec/platform/unsatisfied claim -> MUST BE REJECTED!
	evilOut := e.makeImplOutcome("run-evil-1", candGood, m, sha256Hex([]byte("wrong-spec")), nil)
	evilOut.ManifestDigest = sha256Hex([]byte("wrong-manifest"))
	evilOut.Implementation.SourceManifest.Digest = ""
	evilOut.Implementation.ExpectedScope = nil
	evilOut.OracleIndependence = "candidate_self"
	evilOut.EvidenceKind = "fake_stdout"
	evilOut.Bounds = 0
	evilOut.Platform = "wrong-os/wrong-arch"
	evilOut.Implementation.CaseClaimLinks = []oath.CaseClaimLink{{CaseID: "x", ClaimID: "C1", EventID: "e1", Satisfied: false}}
	evilPredRaw, _ := json.Marshal(evilOut)
	evilPredTampered := strings.Replace(string(evilPredRaw), `"domain_verdict":"pass"`, `"domain_verdict":"fail","DOMAIN_VERDICT":"pass"`, 1)
	evilPredTampered = strings.Replace(evilPredTampered, `"execution_error":null`, `"execution_error":"crash","EXECUTION_ERROR":null`, 1)
	// Build a hand-signed DSSE envelope wrapping the tampered raw JSON payload!
	evilStmtJSON := `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x","digest":{"sha256":"` + sha256Hex([]byte("wrong-subj")) + `"}}],"predicateType":"https://oath.dev/verifier/v1.2","predicate":` + evilPredTampered + `}`
	evilPAE := receipt.DSSEPAE(oath.DSSEPayloadTypeInToto, []byte(evilStmtJSON))
	evilSigPEM, err := receipt.SignSSHSIG(e.verifierPriv, oath.SSHSIGNamespaceVerifier, evilPAE)
	if err != nil {
		t.Fatal(err)
	}
	evilEnv := &oath.DSSEEnvelope{
		PayloadType: oath.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString([]byte(evilStmtJSON)),
		Signatures:  []oath.DSSESignature{{KeyID: e.verifierID.KeyID, Sig: base64.StdEncoding.EncodeToString(evilSigPEM)}},
	}
	evilDir := t.TempDir()
	evilEnvBytes, _ := json.Marshal(evilEnv)
	_ = os.WriteFile(filepath.Join(evilDir, "evil.json"), evilEnvBytes, 0o600)
	code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candGood,
		"--assignments", snapPath, "--outcomes-dir", evilDir)
	if code == int(oath.ExitSuccess) {
		t.Fatalf("EXPLOIT 1 REGRESSION: tampered/downgraded/zero-test outcome returned exit=0! stdout=%s", string(stdout))
	}

	// EXPLOIT 2 (P0-01): Attacker --allowed-signers override in Mode B2 MUST BE REJECTED!
	_, atkPriv, atkLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, atkKeyID, _ := receipt.ParseOpenSSHPublicKey(atkLine)
	atkSigner := oath.SignerIdentity{Principal: "attacker@evil", Role: "verifier", PublicKey: atkLine, KeyID: atkKeyID}
	atkSignersFile := filepath.Join(t.TempDir(), "atk_signers")
	_ = os.WriteFile(atkSignersFile, []byte("attacker@evil role=verifier "+atkLine+"\n"), 0o600)
	atkEnv := e.signStatementDSSE(stmt, oath.SSHSIGNamespaceVerifier, atkSigner, atkPriv)
	atkDir := t.TempDir()
	atkEnvBytes, _ := json.Marshal(atkEnv)
	_ = os.WriteFile(filepath.Join(atkDir, "atk.json"), atkEnvBytes, 0o600)
	code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candGood,
		"--inventory", invPath, "--assignments", snapPath, "--outcomes-dir", atkDir, "--allowed-signers", atkSignersFile)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("EXPLOIT 2 REGRESSION: --allowed-signers override in B2 expected exit=5, got exit=%d stdout=%s", code, string(stdout))
	}

	// EXPLOIT 3 (P0-07): Append-only revocation in .oath/allowed_signers on B MUST BE REJECTED!
	runGit(t, e.repoDir, "reset", "--hard", base)
	revokedBase := commitFiles(t, e.repoDir, "revoke verifier append-only", map[string]string{
		".oath/allowed_signers": allowedLine + e.verifierID.Principal + " role=verifier,revoked " + e.verifierLine + "\n",
	})
	runGit(t, e.repoDir, "update-ref", testTargetRef, revokedBase)
	candAfterRev := commitFiles(t, e.repoDir, "cand after revoke", map[string]string{
		"calc.go": "package cli\nfunc Add(a, b int) int { return a + b + 0 + 0 }\n",
	})
	runGit(t, e.repoDir, "update-ref", testTargetRef, revokedBase)
	mRev := e.makeManifest(candAfterRev)
	specRev := computeSpecDigestFromManifest(e.polEngine, e.pol, mRev)
	outRev := e.makeImplOutcome("run-rev", candAfterRev, mRev, specRev, e.passingObs("example.com/cli/TestAdd"))
	predRev, _ := json.Marshal(outRev)
	stmtRev := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: "manifest", Digest: map[string]string{"sha256": mRev.Digest}}},
		PredicateType: oath.PredicateTypeVerifierOutcome,
		Predicate:     predRev,
	}
	revEnv := e.signStatementDSSE(stmtRev, oath.SSHSIGNamespaceVerifier, e.verifierID, e.verifierPriv)
	revDir := t.TempDir()
	revBytes, _ := json.Marshal(revEnv)
	_ = os.WriteFile(filepath.Join(revDir, "rev.json"), revBytes, 0o600)
	code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", revokedBase, "--candidate", candAfterRev,
		"--inventory", invPath, "--assignments", snapPath, "--outcomes-dir", revDir)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("EXPLOIT 3 REGRESSION: append-only revoked signer expected exit=5, got exit=%d stdout=%s", code, string(stdout))
	}

	// EXPLOIT 4 (P0-08): Chained symlink sandbox escape committed in real Git repo MUST BE REJECTED!
	runGit(t, e.repoDir, "reset", "--hard", base)
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)
	if err := os.MkdirAll(filepath.Join(e.repoDir, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(e.repoDir, "dir", "rootlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dir/rootlink/../..", filepath.Join(e.repoDir, "escape_outside_repo")); err != nil {
		t.Fatal(err)
	}
	runGit(t, e.repoDir, "add", "dir/rootlink", "escape_outside_repo")
	runGit(t, e.repoDir, "commit", "-m", "chained symlink escape")
	candChain := runGit(t, e.repoDir, "rev-parse", "HEAD")
	runGit(t, e.repoDir, "update-ref", testTargetRef, base)
	code, stdout, _ = runGitOath(t, binDir, e.repoDir, "gate", "--json", "--mode", "B2",
		"--repo", e.repoDir, "--ref", testTargetRef, "--base", base, "--candidate", candChain,
		"--inventory", invPath, "--assignments", snapPath)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("EXPLOIT 4 REGRESSION: chained symlink sandbox escape expected exit=5, got exit=%d stdout=%s", code, string(stdout))
	}
}
