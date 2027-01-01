package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/pkg/oath"
)

type cliFixture struct {
	t            *testing.T
	repoDir      string
	extDir       string
	gp           *gitplumb.Client
	polEngine    *policy.Engine
	receiptSvc   *receipt.Service
	baseOID      string
	candOID      string
	pol          *oath.Policy
	verPub       ed25519.PublicKey
	verPriv      ed25519.PrivateKey
	verPubLine   string
	verKeyID     string
	maintPub     ed25519.PublicKey
	maintPriv    ed25519.PrivateKey
	maintPubLine string
	maintKeyID   string
	signersRaw   []byte
	platform     string
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustDecodeSingleJSON(t *testing.T, raw []byte, dst any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		t.Fatalf("stdout is not valid single JSON: %v\nraw: %q", err, string(raw))
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("stdout contained trailing output after JSON object: %v\nraw: %q", err, string(raw))
	}
}

func newCLIFixture(t *testing.T) *cliFixture {
	t.Helper()
	repoDir := t.TempDir()
	extDir := t.TempDir()

	runGitCmd(t, repoDir, "init", "-b", "main")

	verPub, verPriv, verPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("generate verifier key: %v", err)
	}
	_, verKeyID, err := receipt.ParseOpenSSHPublicKey(verPubLine)
	if err != nil {
		t.Fatalf("parse verifier pubkey: %v", err)
	}

	maintPub, maintPriv, maintPubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("generate maintainer key: %v", err)
	}
	_, maintKeyID, err := receipt.ParseOpenSSHPublicKey(maintPubLine)
	if err != nil {
		t.Fatalf("parse maintainer pubkey: %v", err)
	}

	signersRaw := []byte(
		"verifier@example.com,role=verifier " + verPubLine + "\n" +
			"maint@example.com,role=maintainer " + maintPubLine + "\n",
	)

	pol := oath.Policy{
		SchemaVersion:     oath.SchemaVersionPolicy,
		ProjectID:         "demo-proj",
		TargetRef:         "refs/heads/main",
		Mode:              oath.ModeObserve,
		TrustEpoch:        1,
		Salt:              "salt-test-001",
		SpecRootPrefixes:  []string{".oath/spec-chain", ".oath/policy.json", ".oath/allowed_signers", ".oath/revocations"},
		EvidencePrefixes:  []string{".oath/evidence", ".oath/receipts", ".oath/audit"},
		DefaultProfile:    "go-core",
		RequiredProfiles:  []string{"go-core"},
		RequiredVerifiers: []string{"go-test"},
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

	writeFile(t, filepath.Join(repoDir, ".oath", "policy.json"), polBytes)
	writeFile(t, filepath.Join(repoDir, ".oath", "allowed_signers"), signersRaw)
	oraclesRaw, err := json.MarshalIndent([]oath.OracleControl{
		{
			OracleID:             "orc-demo-1",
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
	writeFile(t, filepath.Join(repoDir, ".oath", "oracles.json"), oraclesRaw)
	writeFile(t, filepath.Join(repoDir, "go.mod"), []byte("module example.com/demo\n\ngo 1.21\n"))
	writeFile(t, filepath.Join(repoDir, "demo.go"), []byte("package demo\n\nfunc Add(a, b int) int { return a + b }\n"))
	writeFile(t, filepath.Join(repoDir, "demo_test.go"), []byte("package demo\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 { t.Fatal(\"bad\") }\n}\n"))

	runGitCmd(t, repoDir, "add", ".")
	runGitCmd(t, repoDir, "commit", "-m", "base commit B")
	baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	// Create candidate commit C on a separate branch so refs/heads/main remains at B.
	runGitCmd(t, repoDir, "checkout", "-b", "cand")
	writeFile(t, filepath.Join(repoDir, "demo.go"), []byte("package demo\n\nfunc Add(a, b int) int { return a + b + 0 }\n"))
	runGitCmd(t, repoDir, "add", "demo.go")
	runGitCmd(t, repoDir, "commit", "-m", "candidate commit C")
	candOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	gp, err := gitplumb.New(repoDir)
	if err != nil {
		t.Fatalf("gitplumb.New: %v", err)
	}
	polEngine := policy.NewEngine()
	parsedPol, err := polEngine.ParsePolicy(polBytes)
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}

	return &cliFixture{
		t:            t,
		repoDir:      repoDir,
		extDir:       extDir,
		gp:           gp,
		polEngine:    polEngine,
		receiptSvc:   receipt.NewService(),
		baseOID:      baseOID,
		candOID:      candOID,
		pol:          parsedPol,
		verPub:       verPub,
		verPriv:      verPriv,
		verPubLine:   verPubLine,
		verKeyID:     verKeyID,
		maintPub:     maintPub,
		maintPriv:    maintPriv,
		maintPubLine: maintPubLine,
		maintKeyID:   maintKeyID,
		signersRaw:   signersRaw,
		platform:     runtime.GOOS + "/" + runtime.GOARCH,
	}
}

func (f *cliFixture) writeAbsentAssignments(name string) string {
	f.t.Helper()
	p := filepath.Join(f.extDir, name)
	store, err := review.NewStore(p)
	if err != nil {
		f.t.Fatalf("NewStore: %v", err)
	}
	// Persist an empty store snapshot file via Snapshot JSON (authoritative absence).
	snap := store.Snapshot("snap-empty", nil)
	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		f.t.Fatalf("marshal snap: %v", err)
	}
	writeFile(f.t, p, raw)
	return p
}

func (f *cliFixture) writeInventory(name string, caseID string) string {
	f.t.Helper()
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "go-core",
		Platform:      f.platform,
		Cases: []oath.InventoryCase{
			{
				ID:      caseID,
				Suite:   "example.com/demo",
				Leaf:    "TestAdd",
				Purpose: "unit",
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
	raw, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		f.t.Fatalf("marshal inv: %v", err)
	}
	p := filepath.Join(f.extDir, name)
	writeFile(f.t, p, raw)
	return p
}

func (f *cliFixture) writeSignedOutcome(dir, filename, candOID string, verdict oath.DomainVerdict, caseStatus oath.CaseOutcomeStatus) string {
	f.t.Helper()
	ctx := context.Background()
	candManifest, err := f.gp.BuildSourceManifest(ctx, candOID, false, false)
	if err != nil {
		f.t.Fatalf("BuildSourceManifest: %v", err)
	}
	specDigest := computeSpecDigest(f.polEngine, f.pol, candManifest)
	outcome := oath.VerifierOutcome{
		SchemaVersion:            oath.SchemaVersionVerifierOutcome,
		ProjectID:                f.pol.ProjectID,
		SubjectKind:              oath.SubjectKindImplementation,
		ManifestDigest:           candManifest.Digest,
		Purpose:                  "unit",
		Group:                    "main-group",
		ObligationRevision:       "rev-1",
		DependencyManifestDigest: candManifest.Digest,
		PolicyDigest:             f.pol.Digest,
		SpecIdentity:             specDigest,
		TrustEpoch:               f.pol.TrustEpoch,
		Salt:                     f.pol.Salt,
		ObservableInputsDigest:   candManifest.Digest,
		RunID:                    "run-" + filename,
		ShardID:                  "shard-0",
		VerifierID:               "go-test",
		VerifierBinaryDigest:     strings.Repeat("a", 64),
		CheckerID:                "gotest",
		CheckerDigest:            strings.Repeat("b", 64),
		InvocationDigest:         strings.Repeat("c", 64),
		EnvironmentDigest:        strings.Repeat("d", 64),
		Platform:                 f.platform,
		Profile:                  "go-core",
		ActualIsolationTier:      oath.Tier2,
		ActualIsolationProps: oath.IsolationProperties{
			EphemeralSandbox:       true,
			ReadOnlyInputs:         true,
			PrivateWritableOutputs: true,
			CleanHomeTmp:           true,
			NetworkDenied:          true,
			ResourceLimitsEnforced: true,
			ExternalSupervisor:     true,
		},
		TrustDomain:         "ci-tier2",
		EvidenceKind:        "go_test_json",
		OracleIndependence:  "protected_blackbox",
		IndependentObserver: true,
		Complete:            true,
		Bounds:              1,
		ReplayStatus:        "not_applicable",
		DomainVerdict:       verdict,
		ExecutionError:      oath.NullExecutionError(),
		Implementation: &oath.ImplOutcomePayload{
			ProducingCommit:       candOID,
			CandidateTree:         candManifest.TreeOID,
			SourceManifest:        *candManifest,
			TestedObjectDigest:    candManifest.Digest,
			EffectiveConfigDigest: f.pol.Digest,
			ExpectedScope:         []string{"example.com/demo::TestAdd"},
			ObservedCases: []oath.ObservedCase{
				{
					ID:            "example.com/demo::TestAdd",
					Package:       "example.com/demo",
					Test:          "TestAdd",
					Leaf:          "TestAdd",
					Purpose:       "unit",
					Status:        caseStatus,
					DurationMS:    12,
					TerminalCount: 1,
					Platform:      f.platform,
					Independent:   true,
					EventID:       "ev-1",
				},
			},
		},
	}
	predRaw, err := json.Marshal(outcome)
	if err != nil {
		f.t.Fatalf("marshal outcome: %v", err)
	}
	predCanon, err := f.receiptSvc.CanonicalizeJSON(predRaw)
	if err != nil {
		f.t.Fatalf("canonicalize outcome: %v", err)
	}
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{
				Name:   candOID,
				Digest: map[string]string{"sha256": candManifest.Digest},
			},
		},
		PredicateType: oath.PredicateTypeVerifierOutcome,
		Predicate:     predCanon,
	}
	env, err := f.receiptSvc.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, f.verKeyID, f.verPriv)
	if err != nil {
		f.t.Fatalf("SignStatement: %v", err)
	}
	envRaw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		f.t.Fatalf("marshal env: %v", err)
	}
	p := filepath.Join(dir, filename+".json")
	writeFile(f.t, p, envRaw)
	return p
}

func TestVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"version"}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "oath ") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--help"}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("help failed: code=%d out=%q", code, out.String())
	}
	out.Reset()
	errBuf.Reset()
	code = run([]string{"bogus"}, nil, &out, &errBuf)
	if code != int(oath.ExitIncomplete) {
		t.Fatalf("unknown cmd expected exit 2, got %d", code)
	}
}

func TestInitAndProbe(t *testing.T) {
	f := newCLIFixture(t)
	initPath := filepath.Join(f.extDir, "starter-policy.json")

	var out, errBuf bytes.Buffer
	code := run([]string{"init", "--json", "--quiet", "--repo", f.repoDir, "--project", "demo", "--out", initPath}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("init failed: code=%d err=%s", code, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected silent stderr with --quiet, got %q", errBuf.String())
	}
	var isum initSummary
	mustDecodeSingleJSON(t, out.Bytes(), &isum)
	if !isum.Advisory || isum.TrustGranted || isum.HooksInstalled {
		t.Fatalf("init violated non-trust invariant: %+v", isum)
	}
	raw, err := os.ReadFile(initPath)
	if err != nil {
		t.Fatalf("read starter policy: %v", err)
	}
	if _, err := f.polEngine.ParsePolicy(raw); err != nil {
		t.Fatalf("starter policy failed ParsePolicy: %v", err)
	}

	// Refuse to overwrite existing file.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"init", "--json", "--out", initPath}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("init overwrite expected exit 5, got %d", code)
	}

	// Probe.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"probe", "--json", "--repo", f.repoDir, "--ref", "refs/heads/main"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("probe failed: code=%d err=%s", code, errBuf.String())
	}
	var psum probeSummary
	mustDecodeSingleJSON(t, out.Bytes(), &psum)
	if psum.Scope != "probe" || !psum.GitMeetsMinimum || psum.Mode != oath.ModeObserve || psum.Qualified {
		t.Fatalf("unexpected probe summary: %+v", psum)
	}
}

func TestCheckLocalAndSpecProposal(t *testing.T) {
	f := newCLIFixture(t)

	// Passing local advisory check.
	var out, errBuf bytes.Buffer
	code := run([]string{"check", "--json", "--quiet", "--no-cache", "--repo", f.repoDir, "--base", f.baseOID, "--candidate", f.candOID, "--", "./..."}, nil, &out, &errBuf)
	if code != int(oath.ExitSuccess) {
		t.Fatalf("check pass expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var sum oath.CLISummary
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Scope != "check" || sum.Mode != oath.ModeLocal || sum.Status != oath.StatusEligible {
		t.Fatalf("unexpected check summary: %+v", sum)
	}

	// --spec - valid proposal.
	out.Reset()
	errBuf.Reset()
	prop := `{"project_id":"demo-proj","clauses":[{"id":"C1","op":"add","summary":"new check"}],"affected_ids":["C1"]}`
	code = run([]string{"check", "--spec", "-", "--json", "--repo", f.repoDir}, strings.NewReader(prop), &out, &errBuf)
	if code != 0 {
		t.Fatalf("check --spec failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}
	var ssum specCheckSummary
	mustDecodeSingleJSON(t, out.Bytes(), &ssum)
	if !ssum.Advisory || ssum.ProtectedStatus != "ci_pending" || ssum.SpecRevision == "" {
		t.Fatalf("unexpected spec summary: %+v", ssum)
	}

	// --spec - duplicate JSON keys rejected with exit 5.
	out.Reset()
	errBuf.Reset()
	dupProp := `{"project_id":"a","project_id":"b"}`
	code = run([]string{"check", "--spec", "-", "--json"}, strings.NewReader(dupProp), &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("duplicate key spec expected exit 5, got %d out=%s", code, out.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Reason != oath.ReasonDuplicateJSONKey {
		t.Fatalf("expected duplicate_json_key, got %q", sum.Reason)
	}

	// Failing test -> exit 1.
	runGitCmd(t, f.repoDir, "checkout", "-b", "fail-br", f.candOID)
	writeFile(t, filepath.Join(f.repoDir, "demo.go"), []byte("package demo\n\nfunc Add(a, b int) int { return a - b }\n"))
	runGitCmd(t, f.repoDir, "add", "demo.go")
	runGitCmd(t, f.repoDir, "commit", "-m", "break add")
	failOID := runGitCmd(t, f.repoDir, "rev-parse", "HEAD")

	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--json", "--repo", f.repoDir, "--base", f.baseOID, "--candidate", failOID, "--", "./..."}, nil, &out, &errBuf)
	if code != int(oath.ExitFailed) {
		t.Fatalf("check fail expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Status != oath.StatusFailed {
		t.Fatalf("expected failed status, got %+v", sum)
	}
}

func TestGateExitCodesAndPurity(t *testing.T) {
	f := newCLIFixture(t)
	invPath := f.writeInventory("inv.json", "example.com/demo::TestAdd")
	assignPath := f.writeAbsentAssignments("assignments.json")
	passOutDir := filepath.Join(f.extDir, "outcomes-pass")
	f.writeSignedOutcome(passOutDir, "o1", f.candOID, oath.VerdictPass, oath.CasePass)

	// 1. Eligible (exit 0) -> writes valid receipt, does NOT write eval.
	receiptPath := filepath.Join(f.extDir, "receipt.json")
	evalPath := filepath.Join(f.extDir, "eval-eligible.json")
	var out, errBuf bytes.Buffer
	code := run([]string{
		"gate", "--json", "--quiet",
		"--mode", "B2",
		"--repo", f.repoDir,
		"--ref", "refs/heads/main",
		"--base", f.baseOID,
		"--candidate", f.candOID,
		"--inventory", invPath,
		"--assignments", assignPath,
		"--outcomes-dir", passOutDir,
		"--out-receipt", receiptPath,
		"--out-eval", evalPath,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitSuccess) {
		t.Fatalf("gate eligible expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Fatalf("expected empty stderr with --quiet, got %q", errBuf.String())
	}
	var sum oath.CLISummary
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Scope != "gate" || sum.Mode != oath.ModeEnforced || sum.Status != oath.StatusEligible || sum.ReceiptHash == "" {
		t.Fatalf("unexpected eligible summary: %+v", sum)
	}
	recRaw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatalf("read receipt: %v", err)
	}
	if _, err := f.receiptSvc.ValidateAdmissionReceipt(recRaw); err != nil {
		t.Fatalf("emitted receipt failed strict ValidateAdmissionReceipt: %v", err)
	}
	if _, err := os.Stat(evalPath); err == nil {
		t.Fatalf("eval file must NOT be written when eligible")
	}

	// 2. Failed (exit 1) -> writes eval, does NOT write receipt.
	failOutDir := filepath.Join(f.extDir, "outcomes-fail")
	f.writeSignedOutcome(failOutDir, "o1", f.candOID, oath.VerdictFail, oath.CaseFail)
	receiptPath2 := filepath.Join(f.extDir, "receipt-fail.json")
	evalPath2 := filepath.Join(f.extDir, "eval-fail.json")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", f.candOID,
		"--inventory", invPath,
		"--assignments", assignPath,
		"--outcomes-dir", failOutDir,
		"--out-receipt", receiptPath2,
		"--out-eval", evalPath2,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitFailed) {
		t.Fatalf("gate failed expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Status != oath.StatusFailed {
		t.Fatalf("expected failed status, got %+v", sum)
	}
	if _, err := os.Stat(receiptPath2); err == nil {
		t.Fatalf("receipt must NOT be written when failed")
	}
	if _, err := os.Stat(evalPath2); err != nil {
		t.Fatalf("expected eval file to be written: %v", err)
	}

	// 3. Incomplete (exit 2) when --assignments omitted (R38).
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", f.candOID,
		"--inventory", invPath,
		"--outcomes-dir", passOutDir,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitIncomplete) {
		t.Fatalf("gate missing assignments expected exit 2, got %d out=%s", code, out.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Reason != oath.ReasonAssignmentMissing {
		t.Fatalf("expected assignment_missing, got %+v", sum)
	}

	// 4. Review required (exit 3) on control change, then cleared with signed DSSE waiver (exit 0)!
	runGitCmd(t, f.repoDir, "checkout", "-b", "ctrl-br", f.baseOID)
	writeFile(t, filepath.Join(f.repoDir, "Makefile"), []byte("all:\n\t@true\n"))
	runGitCmd(t, f.repoDir, "add", "Makefile")
	runGitCmd(t, f.repoDir, "commit", "-m", "touch control Makefile")
	ctrlOID := runGitCmd(t, f.repoDir, "rev-parse", "HEAD")

	ctrlOutDir := filepath.Join(f.extDir, "outcomes-ctrl")
	f.writeSignedOutcome(ctrlOutDir, "o1", ctrlOID, oath.VerdictPass, oath.CasePass)

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", ctrlOID,
		"--inventory", invPath,
		"--assignments", assignPath,
		"--outcomes-dir", ctrlOutDir,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitReviewRequired) {
		t.Fatalf("gate control change expected exit 3, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Status != oath.StatusReviewRequired {
		t.Fatalf("expected review_required, got %+v", sum)
	}

	// Sign detached scoped Waiver via `oath waive --create` and re-run gate!
	ctx := context.Background()
	ctrlManifest, err := f.gp.BuildSourceManifest(ctx, ctrlOID, false, false)
	if err != nil {
		t.Fatalf("BuildSourceManifest ctrlOID: %v", err)
	}
	diffEntries, err := f.gp.DiffTree(ctx, f.baseOID, ctrlOID)
	if err != nil {
		t.Fatalf("DiffTree ctrlOID: %v", err)
	}
	diffClass, err := f.polEngine.ClassifyDiff(f.pol, diffEntries, ctrlManifest)
	if err != nil {
		t.Fatalf("ClassifyDiff ctrlOID: %v", err)
	}

	maintKeyPath := filepath.Join(f.extDir, "maint.pem")
	pkcs8, err := x509.MarshalPKCS8PrivateKey(f.maintPriv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	writeFile(t, maintKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	if err := os.Chmod(maintKeyPath, 0o600); err != nil {
		t.Fatalf("chmod maint key: %v", err)
	}

	waiversDir := filepath.Join(f.extDir, "waivers")
	waiverFile := filepath.Join(waiversDir, "w1.json")
	polFile := filepath.Join(f.extDir, "pol.json")
	polRaw, _ := os.ReadFile(filepath.Join(f.repoDir, ".oath", "policy.json"))
	runGitCmd(t, f.repoDir, "checkout", "main")
	polRaw, _ = os.ReadFile(filepath.Join(f.repoDir, ".oath", "policy.json"))
	writeFile(t, polFile, polRaw)
	runGitCmd(t, f.repoDir, "checkout", "ctrl-br")

	baseManifest, err := f.gp.BuildSourceManifest(ctx, f.baseOID, false, false)
	if err != nil {
		t.Fatalf("BuildSourceManifest baseOID: %v", err)
	}
	baseSpecDigest := computeSpecDigest(f.polEngine, f.pol, baseManifest)
	ctrlSpecDigest := computeSpecDigest(f.polEngine, f.pol, ctrlManifest)

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"waive", "--create", "--json",
		"--key", maintKeyPath,
		"--key-id", f.maintKeyID,
		"--policy", polFile,
		"--out", waiverFile,
		"--waiver-id", "w-ctrl-1",
		"--project", f.pol.ProjectID,
		"--ref", f.pol.TargetRef,
		"--base", f.baseOID,
		"--candidate", ctrlOID,
		"--tree", ctrlManifest.TreeOID,
		"--diff", diffClass.DiffDigest,
		"--old-policy", f.pol.Digest,
		"--new-policy", f.pol.Digest,
		"--old-spec", baseSpecDigest,
		"--new-spec", ctrlSpecDigest,
		"--affected-control", "Makefile",
		"--permitted-change", "add_build_target",
		"--reason", "approved makefile target",
		"--signer-id", "maint@example.com",
		"--signer-role", "maintainer",
		"--personal-proof-ref", "ssh:maint-proof-1",
		"--expires", time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("waive --create failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Verify waiver via `oath waive --verify`.
	signersFile := filepath.Join(f.extDir, "allowed_signers")
	writeFile(t, signersFile, f.signersRaw)
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"waive", "--verify", waiverFile, "--json",
		"--allowed-signers", signersFile,
		"--policy", polFile,
		"--base", f.baseOID,
		"--candidate", ctrlOID,
		"--tree", ctrlManifest.TreeOID,
		"--diff", diffClass.DiffDigest,
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("waive --verify failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Re-run gate with waiver + --binding-store + --consume-waivers -> exit 0!
	bindingStorePath := filepath.Join(f.extDir, "bindings.json")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", ctrlOID,
		"--inventory", invPath,
		"--assignments", assignPath,
		"--outcomes-dir", ctrlOutDir,
		"--waivers-dir", waiversDir,
		"--binding-store", bindingStorePath,
		"--consume-waivers",
	}, nil, &out, &errBuf)
	if code != int(oath.ExitSuccess) {
		t.Fatalf("gate with valid waiver expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// Replaying the consumed one-use waiver via --binding-store MUST be rejected (P0-12)!
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", ctrlOID,
		"--inventory", invPath,
		"--assignments", assignPath,
		"--outcomes-dir", ctrlOutDir,
		"--waivers-dir", waiversDir,
		"--binding-store", bindingStorePath,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitReviewRequired) {
		t.Fatalf("replayed consumed waiver expected exit 3, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Reason != oath.ReasonWaiverAlreadyConsumed {
		t.Fatalf("expected waiver_already_consumed, got %+v", sum)
	}

	// 5. Stale (exit 4) when live head moved to a different commit.
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", f.candOID,
		"--live-head", ctrlOID,
		"--inventory", invPath,
		"--assignments", assignPath,
		"--outcomes-dir", passOutDir,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitStale) {
		t.Fatalf("gate stale expected exit 4, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Reason != oath.ReasonHeadAdvanced || !sum.Retryable {
		t.Fatalf("expected head_advanced retryable, got %+v", sum)
	}

	// 6. Policy violations (exit 5):
	// 6a. Prohibited file (conftest.py).
	runGitCmd(t, f.repoDir, "checkout", "-b", "evil-br", f.baseOID)
	writeFile(t, filepath.Join(f.repoDir, "conftest.py"), []byte("# evil\n"))
	runGitCmd(t, f.repoDir, "add", "conftest.py")
	runGitCmd(t, f.repoDir, "commit", "-m", "add conftest.py")
	evilOID := runGitCmd(t, f.repoDir, "rev-parse", "HEAD")

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", evilOID,
		"--inventory", invPath,
		"--assignments", assignPath,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("gate prohibited file expected exit 5, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
	mustDecodeSingleJSON(t, out.Bytes(), &sum)
	if sum.Status != oath.StatusPolicyViolation {
		t.Fatalf("expected policy_violation, got %+v", sum)
	}

	// 6b. Caller-supplied weaker --policy rejected (exit 5).
	weakPol := *f.pol
	weakPol.Digest = ""
	weakPol.HardFloors.MinIsolationTier = oath.Tier0
	weakPol.HardFloors.RequireVerifiedTier2 = false
	weakBytes, _ := json.MarshalIndent(weakPol, "", "  ")
	weakPath := filepath.Join(f.extDir, "weak-policy.json")
	writeFile(t, weakPath, weakBytes)

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", f.candOID,
		"--policy", weakPath,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("gate weaker policy expected exit 5, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// 6c. --gotest-json rejected in B2 mode (exit 5).
	gotestFile := filepath.Join(f.extDir, "gt.json")
	writeFile(t, gotestFile, []byte(`{"Action":"pass","Package":"example.com/demo","Test":"TestAdd"}`+"\n"))
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json",
		"--mode", "B2",
		"--repo", f.repoDir,
		"--base", f.baseOID,
		"--candidate", f.candOID,
		"--gotest-json", gotestFile,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("gate B2 --gotest-json expected exit 5, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}
}

func TestWaiveAgentRoleRejected(t *testing.T) {
	_, priv, _, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	keyPath := filepath.Join(t.TempDir(), "agent.key")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(priv.Seed())), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	var out, errBuf bytes.Buffer
	code := run([]string{
		"waive", "--create", "--json",
		"--key", keyPath,
		"--waiver-id", "w-agent",
		"--base", strings.Repeat("1", 40),
		"--candidate", strings.Repeat("2", 40),
		"--tree", strings.Repeat("3", 40),
		"--diff", strings.Repeat("4", 64),
		"--signer-role", "agent",
	}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("agent waiver expected exit 5, got %d out=%s", code, out.String())
	}
}

func TestGitOathSubcommandDispatch(t *testing.T) {
	f := newCLIFixture(t)
	binDir := t.TempDir()
	oathBin := filepath.Join(binDir, "oath")
	gitOathBin := filepath.Join(binDir, "git-oath")

	build := exec.Command("go", "build", "-trimpath", "-o", oathBin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	if err := os.Symlink(oathBin, gitOathBin); err != nil {
		t.Fatalf("symlink git-oath: %v", err)
	}

	cmd := exec.Command("git", "oath", "probe", "--json", "--repo", f.repoDir, "--ref", "refs/heads/main")
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("git oath probe --json failed: %v\nstdout=%s\nstderr=%s", err, stdout.String(), stderr.String())
	}
	var psum probeSummary
	mustDecodeSingleJSON(t, stdout.Bytes(), &psum)
	if psum.Scope != "probe" || !psum.GitMeetsMinimum || psum.Mode != oath.ModeObserve {
		t.Fatalf("unexpected git oath probe output: %+v", psum)
	}
}

func TestCLISecurityHardeningRegressions(t *testing.T) {
	f := newCLIFixture(t)
	invPath := f.writeInventory("inv.json", "example.com/demo::TestAdd")
	assignPath := f.writeAbsentAssignments("assignments.json")
	passOutDir := filepath.Join(f.extDir, "outcomes-sec-pass")
	f.writeSignedOutcome(passOutDir, "o1", f.candOID, oath.VerdictPass, oath.CasePass)

	// P0-01: --allowed-signers override forbidden in Mode B2 (exit 5).
	atkSigners := filepath.Join(f.extDir, "atk_signers")
	writeFile(t, atkSigners, f.signersRaw)
	var out, errBuf bytes.Buffer
	code := run([]string{
		"gate", "--json", "--mode", "B2",
		"--repo", f.repoDir, "--base", f.baseOID, "--candidate", f.candOID,
		"--allowed-signers", atkSigners,
		"--inventory", invPath, "--assignments", assignPath, "--outcomes-dir", passOutDir,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("P0-01: B2 --allowed-signers override expected exit 5, got %d out=%s", code, out.String())
	}

	// P0-01: .oath/revocations on protected base B revokes verifier key.
	runGitCmd(t, f.repoDir, "checkout", "main")
	writeFile(t, filepath.Join(f.repoDir, ".oath", "revocations"), []byte("verifier@example.com,role=verifier "+f.verPubLine+"\n"))
	runGitCmd(t, f.repoDir, "add", ".oath/revocations")
	runGitCmd(t, f.repoDir, "commit", "-m", "revoke verifier")
	revBaseOID := runGitCmd(t, f.repoDir, "rev-parse", "HEAD")
	runGitCmd(t, f.repoDir, "checkout", "cand")
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json", "--mode", "B2",
		"--repo", f.repoDir, "--base", revBaseOID, "--candidate", f.candOID,
		"--inventory", invPath, "--assignments", assignPath, "--outcomes-dir", passOutDir,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("P0-01: revoked key via .oath/revocations expected exit 5, got %d out=%s", code, out.String())
	}

	// P2-04: positional arg starting with '-' rejected in check.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--json", "--repo", f.repoDir, "--", "-count=0", "./..."}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("P2-04: flag-like positional arg expected exit 5, got %d out=%s", code, out.String())
	}

	// P1-02: check --candidate runs against isolated checkout of C, ignoring dirty working tree.
	writeFile(t, filepath.Join(f.repoDir, "demo.go"), []byte("package demo\n\nfunc Add(a, b int) int { return 999999 }\n"))
	out.Reset()
	errBuf.Reset()
	code = run([]string{"check", "--json", "--repo", f.repoDir, "--base", f.baseOID, "--candidate", f.candOID, "--", "./..."}, nil, &out, &errBuf)
	if code != int(oath.ExitSuccess) {
		t.Fatalf("P1-02: check --candidate must ignore dirty working tree and pass clean C, got %d out=%s err=%s", code, out.String(), errBuf.String())
	}

	// P1-17: live head == candOID != baseOID must report stale (head_advanced, exit 4).
	runGitCmd(t, f.repoDir, "checkout", "--force", "main")
	runGitCmd(t, f.repoDir, "reset", "--hard", f.candOID)
	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"gate", "--json", "--mode", "B2",
		"--repo", f.repoDir, "--ref", "refs/heads/main",
		"--base", f.baseOID, "--candidate", f.candOID,
		"--inventory", invPath, "--assignments", assignPath, "--outcomes-dir", passOutDir,
	}, nil, &out, &errBuf)
	if code != int(oath.ExitStale) {
		t.Fatalf("P1-17: targetRef==candOID!=baseOID expected stale exit 4, got %d out=%s", code, out.String())
	}

	// P1-19: waive --verify rejects structural defects even without --policy.
	badExp := time.Now().UTC().Add(time.Hour)
	badWaiver := oath.Waiver{
		SchemaVersion:       oath.SchemaVersionWaiver,
		WaiverID:            "w-bad-generic",
		ProjectID:           "demo-proj",
		TargetRef:           "refs/heads/main",
		BaseCommit:          f.baseOID,
		CandidateCommit:     f.candOID,
		TreeDigest:          strings.Repeat("1", 40),
		DiffDigest:          strings.Repeat("2", 64),
		OldPolicyDigest:     f.pol.Digest,
		NewPolicyDigest:     f.pol.Digest,
		OldSpecDigest:       "s1",
		NewSpecDigest:       "s1",
		AffectedControls:    []string{"Makefile"},
		PermittedChange:     "*",
		Reason:              "generic bypass attempt",
		SignerID:            "maint@example.com",
		SignerRole:          "maintainer",
		ExpiresAt:           &badExp,
		DistinctFromMeaning: true,
	}
	bwRaw, _ := json.Marshal(badWaiver)
	bwCanon, _ := f.receiptSvc.CanonicalizeJSON(bwRaw)
	bwSum := sha256.Sum256(bwCanon)
	bwStmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: badWaiver.WaiverID, Digest: map[string]string{"sha256": hex.EncodeToString(bwSum[:])}}},
		PredicateType: oath.PredicateTypeWaiver,
		Predicate:     bwCanon,
	}
	bwEnv, err := f.receiptSvc.SignStatement(bwStmt, oath.SSHSIGNamespaceWaiver, f.maintKeyID, f.maintPriv)
	if err != nil {
		t.Fatalf("sign bad waiver: %v", err)
	}
	bwEnvRaw, _ := json.Marshal(bwEnv)
	bwPath := filepath.Join(f.extDir, "bad-waiver.json")
	writeFile(t, bwPath, bwEnvRaw)
	signersFile := filepath.Join(f.extDir, "sec-allowed_signers")
	writeFile(t, signersFile, f.signersRaw)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"waive", "--verify", bwPath, "--json", "--allowed-signers", signersFile}, nil, &out, &errBuf)
	if code != int(oath.ExitPolicyViolation) {
		t.Fatalf("P1-19: waive --verify without --policy must reject generic PermittedChange '*', got %d out=%s", code, out.String())
	}
}
