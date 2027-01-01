package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/internal/sandbox"
	"github.com/Code000-211/oath/pkg/oath"
)

// TestHelperHoldDeadOwnerLock is invoked strictly as a subprocess by
// TestIssue1_Item1_OverlappingCoalesceTimeoutAndDeadOwnerRecovery to prove
// kernel-backed flock release after a real SIGKILL of an owner process.
func TestHelperHoldDeadOwnerLock(t *testing.T) {
	if os.Getenv("OATH_TEST_DEAD_OWNER_HELPER") != "1" {
		return
	}
	schedPath := os.Getenv("OATH_TEST_SCHED_PATH")
	keyJSON := os.Getenv("OATH_TEST_KEY_JSON")
	runID := os.Getenv("OATH_TEST_RUN_ID")
	readyFile := os.Getenv("OATH_TEST_READY_FILE")
	budget := 1
	if os.Getenv("OATH_TEST_BUDGET") == "4" {
		budget = 4
	}

	var key runner.GroupKey
	if err := json.Unmarshal([]byte(keyJSON), &key); err != nil {
		t.Fatalf("unmarshal key: %v", err)
	}
	// Acquire per-run kernel flock and intentionally keep it open until SIGKILL.
	if _, err := runner.AcquireRunExecutionLock(schedPath, runID); err != nil {
		t.Fatalf("AcquireRunExecutionLock: %v", err)
	}
	sched, err := runner.NewPersistentGroupScheduler(schedPath, 2, budget)
	if err != nil {
		t.Fatalf("NewPersistentGroupScheduler: %v", err)
	}
	if _, dup, err := sched.PlanWithOwnerMeta(key, runID, "gotest-tier2", runner.LocalHostID(), true); err != nil || dup {
		t.Fatalf("PlanWithOwnerMeta: dup=%v err=%v", dup, err)
	}
	if err := os.WriteFile(readyFile, []byte("READY\n"), 0o600); err != nil {
		t.Fatalf("write ready file: %v", err)
	}
	// Block indefinitely until parent sends SIGKILL.
	select {}
}

type issue1TestFixture struct {
	repoDir    string
	extDir     string
	baseOID    string
	verPriv    ed25519.PrivateKey
	verKeyPath string
	verKeyID   string
	pubPriv    ed25519.PrivateKey
	pubKeyPath string
	pubKeyID   string
	pol        oath.Policy
}

func setupIssue1Fixture(t *testing.T, projectID string, budget int, extraProfiles []string, invCases []oath.InventoryCase, files map[string]string) *issue1TestFixture {
	t.Helper()
	if _, props, err := sandbox.NewTier2Launcher(t.Context()); err != nil || !props.VerifiedTier2() {
		t.Skipf("Tier-2 bwrap unavailable: %v", err)
	}

	repoDir := t.TempDir()
	extDir := t.TempDir()
	runGitCmd(t, repoDir, "init", "-b", "main")

	verPub, verPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubPub, pubPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	verKeyPath := filepath.Join(extDir, "verifier.pem")
	pubKeyPath := filepath.Join(extDir, "publisher.pem")
	writeEd25519KeyPEM(t, verKeyPath, verPriv)
	writeEd25519KeyPEM(t, pubKeyPath, pubPriv)

	verPubLine, err := receipt.FormatOpenSSHPublicKey(verPub)
	if err != nil {
		t.Fatal(err)
	}
	pubPubLine, err := receipt.FormatOpenSSHPublicKey(pubPub)
	if err != nil {
		t.Fatal(err)
	}
	_, verKeyID, err := receipt.ParseOpenSSHPublicKey(verPubLine)
	if err != nil {
		t.Fatal(err)
	}
	_, pubKeyID, err := receipt.ParseOpenSSHPublicKey(pubPubLine)
	if err != nil {
		t.Fatal(err)
	}

	reqProfiles := []string{"go-core"}
	if len(extraProfiles) > 0 {
		reqProfiles = extraProfiles
	}
	pol := oath.Policy{
		SchemaVersion:      "oath.policy/v1",
		ProjectID:          projectID,
		TargetRef:          "refs/heads/main",
		Mode:               oath.ModeEnforced,
		TrustEpoch:         1,
		Salt:               "issue1-salt-" + projectID,
		DefaultProfile:     reqProfiles[0],
		RequiredProfiles:   reqProfiles,
		RequiredVerifiers:  []string{"gotest-tier2"},
		MaxInfraRetries:    2,
		GlobalWorkerBudget: oath.Counter(budget),
		SpecRootPrefixes:   []string{"specs/"},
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
	for i := range invCases {
		if invCases[i].Commitment.MinIsolationTier == 0 {
			invCases[i].Commitment = pol.HardFloors
		}
	}
	polBytes, _ := json.MarshalIndent(pol, "", "  ")
	invBytes, _ := json.MarshalIndent(oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       reqProfiles[0],
		Platform:      defaultPlatform(),
		Cases:         invCases,
	}, "", "  ")
	signersRaw := []byte(fmt.Sprintf("verifier@acme.dev,role=verifier %s\npublisher@acme.dev,role=publisher %s\n", verPubLine, pubPubLine))
	oraclesBytes, _ := json.MarshalIndent([]oath.OracleControl{{
		OracleID:             "orc-issue1",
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
	for rel, content := range files {
		writeFile(t, filepath.Join(repoDir, rel), []byte(content))
	}
	runGitCmd(t, repoDir, "add", ".")
	runGitCmd(t, repoDir, "commit", "-m", "base B")
	baseOID := runGitCmd(t, repoDir, "rev-parse", "HEAD")

	return &issue1TestFixture{
		repoDir:    repoDir,
		extDir:     extDir,
		baseOID:    baseOID,
		verPriv:    verPriv,
		verKeyPath: verKeyPath,
		verKeyID:   verKeyID,
		pubPriv:    pubPriv,
		pubKeyPath: pubKeyPath,
		pubKeyID:   pubKeyID,
		pol:        pol,
	}
}

func spawnAndKillDeadOwnerProcess(t *testing.T, schedPath string, key runner.GroupKey, runID string, budget int) {
	t.Helper()
	keyBytes, err := json.Marshal(key)
	if err != nil {
		t.Fatal(err)
	}
	readyFile := filepath.Join(t.TempDir(), "ready.txt")
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHoldDeadOwnerLock$")
	cmd.Env = append(os.Environ(),
		"OATH_TEST_DEAD_OWNER_HELPER=1",
		"OATH_TEST_SCHED_PATH="+schedPath,
		"OATH_TEST_KEY_JSON="+string(keyBytes),
		"OATH_TEST_RUN_ID="+runID,
		"OATH_TEST_READY_FILE="+readyFile,
		fmt.Sprintf("OATH_TEST_BUDGET=%d", budget),
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dead-owner helper subprocess: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(readyFile); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("dead-owner helper never became ready")
	}
	// Hard SIGKILL: kernel releases flock without running CompleteAttempt or removing lock file.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL dead-owner helper: %v", err)
	}
	_ = cmd.Wait()
}

func computeV2EffDigestForTest(t *testing.T, repoDir, baseOID, candOID, profile, purpose, vid string, pkgs, expPkgs, expScope []string) (string, string, *oath.Policy, *oath.SourceManifest, string) {
	t.Helper()
	gp, err := gitplumb.New(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	polEng := policy.NewEngine()
	pol, _, err := loadProtectedPolicy(t.Context(), gp, polEng, baseOID, "", oath.ModeEnforced)
	if err != nil {
		t.Fatal(err)
	}
	man, err := gp.BuildSourceManifest(t.Context(), candOID, pol.AllowSubmodules, pol.AllowLFS)
	if err != nil {
		t.Fatal(err)
	}
	specDig := computeSpecDigest(polEng, pol, man)
	treeDig, err := gitplumb.ComputeTreeContentDigest(man)
	if err != nil {
		t.Fatal(err)
	}
	effV2, _ := receipt.SHA256Canonical(struct {
		TreeContentDigest string              `json:"tree_content_digest"`
		PolicyDigest      string              `json:"policy_digest"`
		SpecIdentity      string              `json:"spec_identity"`
		Salt              string              `json:"salt"`
		Platform          string              `json:"platform"`
		Profile           string              `json:"profile"`
		Purpose           string              `json:"purpose"`
		VerifierID        string              `json:"verifier_id"`
		Packages          []string            `json:"packages,omitempty"`
		ExpectedPackages  []string            `json:"expected_packages,omitempty"`
		ExpectedScope     []string            `json:"expected_scope,omitempty"`
		ClaimMappings     map[string][]string `json:"claim_mappings,omitempty"`
	}{
		TreeContentDigest: treeDig,
		PolicyDigest:      pol.Digest,
		SpecIdentity:      specDig,
		Salt:              pol.Salt,
		Platform:          defaultPlatform(),
		Profile:           profile,
		Purpose:           purpose,
		VerifierID:        vid,
		Packages:          pkgs,
		ExpectedPackages:  expPkgs,
		ExpectedScope:     expScope,
		ClaimMappings:     map[string][]string{},
	})
	effV1, _ := receipt.SHA256Canonical(struct {
		CommitOID        string              `json:"commit_oid"`
		PolicyDigest     string              `json:"policy_digest"`
		SpecIdentity     string              `json:"spec_identity"`
		ManifestDigest   string              `json:"manifest_digest"`
		Platform         string              `json:"platform"`
		Profile          string              `json:"profile"`
		Purpose          string              `json:"purpose"`
		VerifierID       string              `json:"verifier_id"`
		Packages         []string            `json:"packages,omitempty"`
		ExpectedPackages []string            `json:"expected_packages,omitempty"`
		ExpectedScope    []string            `json:"expected_scope,omitempty"`
		ClaimMappings    map[string][]string `json:"claim_mappings,omitempty"`
	}{
		CommitOID:        candOID,
		PolicyDigest:     pol.Digest,
		SpecIdentity:     specDig,
		ManifestDigest:   man.Digest,
		Platform:         defaultPlatform(),
		Profile:          profile,
		Purpose:          purpose,
		VerifierID:       vid,
		Packages:         pkgs,
		ExpectedPackages: expPkgs,
		ExpectedScope:    expScope,
		ClaimMappings:    map[string][]string{},
	})
	return effV2, effV1, pol, man, specDig
}

// TestIssue1_Item1_OverlappingCoalesceTimeoutAndDeadOwnerRecovery verifies:
//  1. Two overlapping `oath attest` callers execute bwrap/go-test STRICTLY ONCE (launch counter == 1)
//     and both receive cryptographically verified DSSE outcomes written to separate --out paths.
//  2. A waiter whose --wait-timeout expires while the owner is live exits 2 without releasing the
//     worker slot, authorizing a retry, or altering the owner's result.
//  3. A confirmed dead owner (real SIGKILL'd subprocess holding kernel flock) is atomically
//     reconciled so GlobalWorkerBudget=1 is NOT exhausted (both same-group retry and unrelated group).
//  4. Unknown cross-runner liveness (HostID != local host) stays blocked (exit 2) without releasing the slot.
func TestIssue1_Item1_OverlappingCoalesceTimeoutAndDeadOwnerRecovery(t *testing.T) {
	fx := setupIssue1Fixture(t, "github.com/acme/issue1-item1", 1, nil, []oath.InventoryCase{{
		ID:      "example.com/item1/TestOK",
		Suite:   "example.com/item1",
		Leaf:    "TestOK",
		Purpose: "contract",
		Profile: "go-core",
	}}, map[string]string{
		"go.mod":     "module example.com/item1\n\ngo 1.21\n",
		"ok_test.go": "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) {}\n",
	})

	// Create candidate C1 (overlapping coalesce), C2 (slow live owner + timeout),
	// C3 (dead owner same-group recovery), C4 (dead owner cross-group budget sweep), C5 (remote host).
	makeCommit := func(branch, body string) string {
		runGitCmd(t, fx.repoDir, "checkout", "-b", branch, fx.baseOID)
		writeFile(t, filepath.Join(fx.repoDir, "ok_test.go"), []byte(body))
		runGitCmd(t, fx.repoDir, "add", "ok_test.go")
		runGitCmd(t, fx.repoDir, "commit", "-m", branch)
		oid := runGitCmd(t, fx.repoDir, "rev-parse", "HEAD")
		runGitCmd(t, fx.repoDir, "checkout", "main")
		return oid
	}
	c1 := makeCommit("cand-overlap", "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 1 }\n")
	c2 := makeCommit("cand-timeout", "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 2 }\n")
	c3 := makeCommit("cand-dead-same", "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 3 }\n")
	c4Dead := makeCommit("cand-dead-other", "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 4 }\n")
	c4Live := makeCommit("cand-budget-after-dead", "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 5 }\n")
	c5Remote := makeCommit("cand-remote-owner", "package item1\nimport \"testing\"\nfunc TestOK(t *testing.T) { _ = 6 }\n")

	// 1. Two overlapping callers on C1 -> STRICTLY 1 actual sandbox launch!
	{
		schedPath := filepath.Join(fx.extDir, "sched-overlap.json")
		out1Path := filepath.Join(fx.extDir, "overlap-1", "out1.dsse.json")
		out2Path := filepath.Join(fx.extDir, "overlap-2", "out2.dsse.json")
		var launches atomic.Int32
		ownerEntered := make(chan struct{})
		releaseOwner := make(chan struct{})
		restore := setAttestLaunchHook(func(runID string) {
			if launches.Add(1) == 1 {
				close(ownerEntered)
				<-releaseOwner
			}
		})
		defer restore()

		var (
			wg           sync.WaitGroup
			code1, code2 int
			buf1, err1   bytes.Buffer
			buf2, err2   bytes.Buffer
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			code1 = run([]string{
				"attest", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
				"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
				"--scheduler-state", schedPath,
				"--wait-timeout", "30s",
				"--out", out1Path,
				"--", "./...",
			}, nil, &buf1, &err1)
		}()

		// Wait deterministically until Owner is registered and inside AttestRun.
		<-ownerEntered

		// Launch overlapping Caller 2 while Owner is STILL active!
		wg.Add(1)
		go func() {
			defer wg.Done()
			code2 = run([]string{
				"attest", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
				"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
				"--scheduler-state", schedPath,
				"--wait-timeout", "30s",
				"--out", out2Path,
				"--", "./...",
			}, nil, &buf2, &err2)
		}()

		// Give Caller 2 enough time to hit Plan (dup==true) and enter bounded observation, then release Owner.
		time.Sleep(150 * time.Millisecond)
		close(releaseOwner)
		wg.Wait()
		restore()

		if code1 != int(oath.ExitSuccess) || code2 != int(oath.ExitSuccess) {
			t.Fatalf("overlapping attest failed: code1=%d out1=%s err1=%s | code2=%d out2=%s err2=%s",
				code1, buf1.String(), err1.String(), code2, buf2.String(), err2.String())
		}
		if launches.Load() != 1 {
			t.Fatalf("Item 1 REGRESSION: expected EXACTLY 1 actual sandbox launch for two overlapping callers, got %d", launches.Load())
		}
		var sum1, sum2 attestSummary
		mustDecodeSingleJSON(t, buf1.Bytes(), &sum1)
		mustDecodeSingleJSON(t, buf2.Bytes(), &sum2)
		if sum1.RunID == "" || sum1.RunID != sum2.RunID {
			t.Fatalf("expected overlapping callers to share originating run_id, got %q vs %q", sum1.RunID, sum2.RunID)
		}
		if sum1.Reused || !sum2.Reused {
			t.Fatalf("expected owner Reused=false and waiter Reused=true, got owner=%v waiter=%v", sum1.Reused, sum2.Reused)
		}
		// Both separate --out files must exist and verify cleanly in B2 gate!
		absentAssign := filepath.Join(fx.extDir, "absent-assign.json")
		writeFile(t, absentAssign, []byte(`{"snapshot_id":"s1","authoritative_lookup":true,"authoritative_absent":true}`))
		for i, outDir := range []string{filepath.Dir(out1Path), filepath.Dir(out2Path)} {
			var gOut, gErr bytes.Buffer
			gCode := run([]string{
				"gate", "--mode", "B2", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
				"--assignments", absentAssign,
				"--outcomes-dir", outDir,
				"--scheduler-state", schedPath,
			}, nil, &gOut, &gErr)
			if gCode != int(oath.ExitSuccess) {
				t.Fatalf("gate verification of caller #%d DSSE outcome failed: exit=%d out=%s err=%s", i+1, gCode, gOut.String(), gErr.String())
			}
		}
	}

	// 2. Slow live owner + waiter short --wait-timeout -> waiter exits 2 WITHOUT releasing slot or altering owner!
	{
		schedPath := filepath.Join(fx.extDir, "sched-timeout.json")
		outOwner := filepath.Join(fx.extDir, "timeout-owner.dsse.json")
		outWaiter := filepath.Join(fx.extDir, "timeout-waiter.dsse.json")
		var launches atomic.Int32
		ownerEntered := make(chan struct{})
		releaseOwner := make(chan struct{})
		restore := setAttestLaunchHook(func(runID string) {
			if launches.Add(1) == 1 {
				close(ownerEntered)
				<-releaseOwner
			}
		})
		defer restore()

		var (
			wg        sync.WaitGroup
			ownerCode int
			ownerOut  bytes.Buffer
			ownerErr  bytes.Buffer
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ownerCode = run([]string{
				"attest", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c2,
				"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
				"--scheduler-state", schedPath,
				"--out", outOwner,
				"--", "./...",
			}, nil, &ownerOut, &ownerErr)
		}()
		<-ownerEntered

		// Waiter times out at 250ms while owner is live.
		var wOut, wErr bytes.Buffer
		waiterCode := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c2,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--wait-timeout", "250ms",
			"--out", outWaiter,
			"--", "./...",
		}, nil, &wOut, &wErr)
		if waiterCode != int(oath.ExitIncomplete) {
			close(releaseOwner)
			wg.Wait()
			t.Fatalf("expected waiter timeout exit 2, got %d out=%s err=%s", waiterCode, wOut.String(), wErr.String())
		}
		var wSum attestSummary
		mustDecodeSingleJSON(t, wOut.Bytes(), &wSum)
		if wSum.Status != oath.StatusInconclusive || wSum.Reason != oath.ReasonIncompleteExecution {
			close(releaseOwner)
			wg.Wait()
			t.Fatalf("unexpected waiter timeout summary: %+v", wSum)
		}
		if _, statErr := os.Stat(outWaiter); !os.IsNotExist(statErr) {
			close(releaseOwner)
			wg.Wait()
			t.Fatalf("timed-out waiter must not write --out")
		}
		// Verify slot is STILL occupied and owner attempt is STILL AttemptPlanned (untouched!).
		psCheck, err := runner.NewPersistentGroupScheduler(schedPath, 2, 1)
		if err != nil {
			close(releaseOwner)
			wg.Wait()
			t.Fatal(err)
		}
		if psCheck.ActiveWorkers() != 1 {
			close(releaseOwner)
			wg.Wait()
			t.Fatalf("waiter timeout MUST NOT release active worker slot; got ActiveWorkers=%d", psCheck.ActiveWorkers())
		}
		if launches.Load() != 1 {
			close(releaseOwner)
			wg.Wait()
			t.Fatalf("waiter timeout MUST NOT launch a second execution; got launches=%d", launches.Load())
		}

		// Now unblock owner -> owner MUST complete cleanly with exit 0!
		close(releaseOwner)
		wg.Wait()
		restore()
		if ownerCode != int(oath.ExitSuccess) {
			t.Fatalf("owner failed after waiter timeout: exit=%d out=%s err=%s", ownerCode, ownerOut.String(), ownerErr.String())
		}
		if psCheck.ActiveWorkers() != 0 {
			t.Fatalf("expected ActiveWorkers=0 after owner completion, got %d", psCheck.ActiveWorkers())
		}
	}

	// 3. Real SIGKILL'd dead owner on same group C3 -> kernel flock released -> waiter reconciles & recovers with 1 launch!
	{
		schedPath := filepath.Join(fx.extDir, "sched-dead-same.json")
		effV2, _, pol, _, _ := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, c3, "go-core", "contract", "gotest-tier2", []string{"./..."}, []string{"example.com/item1"}, []string{"example.com/item1/TestOK"})
		keyC3 := runner.GroupKey{
			ProjectID:            pol.ProjectID,
			EffectiveInputDigest: effV2,
			Profile:              "go-core",
			Purpose:              "contract",
			Group:                "commit:" + c3,
		}
		spawnAndKillDeadOwnerProcess(t, schedPath, keyC3, "attest-killed-same-1", 1)

		// Before recovery, GlobalWorkerBudget=1 is 100% occupied by the dead owner.
		psCheck, err := runner.NewPersistentGroupScheduler(schedPath, 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		if psCheck.ActiveWorkers() != 1 {
			t.Fatalf("expected dead owner to hold 1 active slot prior to recovery, got %d", psCheck.ActiveWorkers())
		}

		var launches atomic.Int32
		restore := setAttestLaunchHook(func(runID string) { launches.Add(1) })
		defer restore()

		var out, errBuf bytes.Buffer
		outPath := filepath.Join(fx.extDir, "dead-same-recovered.dsse.json")
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c3,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--out", outPath,
			"--", "./...",
		}, nil, &out, &errBuf)
		restore()
		if code != int(oath.ExitSuccess) {
			t.Fatalf("dead-owner recovery on same group failed: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if launches.Load() != 1 {
			t.Fatalf("expected EXACTLY 1 recovery launch, got %d", launches.Load())
		}
		if psCheck.ActiveWorkers() != 0 {
			t.Fatalf("expected ActiveWorkers=0 after recovery completion, got %d", psCheck.ActiveWorkers())
		}
		snap, ok := psCheck.Snapshot(keyC3)
		if !ok || len(snap.Attempts) != 2 || !snap.SupersededRunIDs["attest-killed-same-1"] || snap.Attempts[1].State != runner.AttemptSucceeded {
			t.Fatalf("expected dead owner superseded and attempt #2 succeeded, got ok=%v snap=%+v", ok, snap)
		}
	}

	// 4. Real SIGKILL'd dead owner on C4Dead holds sole GlobalWorkerBudget=1 slot -> unrelated C4Live sweeps dead owner & succeeds!
	{
		schedPath := filepath.Join(fx.extDir, "sched-dead-budget.json")
		effV2, _, pol, _, _ := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, c4Dead, "go-core", "contract", "gotest-tier2", []string{"./..."}, []string{"example.com/item1"}, []string{"example.com/item1/TestOK"})
		keyDead := runner.GroupKey{
			ProjectID:            pol.ProjectID,
			EffectiveInputDigest: effV2,
			Profile:              "go-core",
			Purpose:              "contract",
			Group:                "commit:" + c4Dead,
		}
		spawnAndKillDeadOwnerProcess(t, schedPath, keyDead, "attest-killed-other-1", 1)

		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c4Live,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("dead owner on unrelated commit should not wedge GlobalWorkerBudget=1: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		psCheck, err := runner.NewPersistentGroupScheduler(schedPath, 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		if psCheck.ActiveWorkers() != 0 {
			t.Fatalf("expected ActiveWorkers=0 after cross-group sweep + completion, got %d", psCheck.ActiveWorkers())
		}
	}

	// 5. Cross-runner unknown liveness (HostID != local host) -> MUST stay blocked (exit 2), zero launch, slot NOT released!
	{
		schedPath := filepath.Join(fx.extDir, "sched-remote.json")
		effV2, _, pol, _, _ := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, c5Remote, "go-core", "contract", "gotest-tier2", []string{"./..."}, []string{"example.com/item1"}, []string{"example.com/item1/TestOK"})
		keyRemote := runner.GroupKey{
			ProjectID:            pol.ProjectID,
			EffectiveInputDigest: effV2,
			Profile:              "go-core",
			Purpose:              "contract",
			Group:                "commit:" + c5Remote,
		}
		psRem, err := runner.NewPersistentGroupScheduler(schedPath, 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := psRem.PlanWithOwnerMeta(keyRemote, "attest-remote-runner-1", "gotest-tier2", "host-different-runner-vm-999", true); err != nil {
			t.Fatal(err)
		}

		var launches atomic.Int32
		restore := setAttestLaunchHook(func(runID string) { launches.Add(1) })
		defer restore()

		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c5Remote,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--wait-timeout", "200ms",
			"--", "./...",
		}, nil, &out, &errBuf)
		restore()
		if code != int(oath.ExitIncomplete) {
			t.Fatalf("remote-runner unknown liveness MUST exit 2, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if launches.Load() != 0 {
			t.Fatalf("remote-runner unknown liveness MUST NOT launch retry, got launches=%d", launches.Load())
		}
		if psRem.ActiveWorkers() != 1 {
			t.Fatalf("remote-runner unknown liveness MUST NOT release worker slot, got ActiveWorkers=%d", psRem.ActiveWorkers())
		}
	}

	// 6. Blocker 1 regression: after a sealed pass on C1 (GlobalWorkerBudget=1), TWO overlapping
	//    callers pointed at the SAME new empty external --result-cache MUST coalesce onto ONE
	//    budgeted re-verification owner (launches == 1, same fresh RunID distinct from original,
	//    both outputs pass B2 gate, scheduler records attempt #2), and subsequent sequential
	//    --no-cache still performs an explicit cold run (attempt #3, Reused=false)!
	{
		schedPath := filepath.Join(fx.extDir, "sched-reverify-coalesce.json")
		initCache := filepath.Join(fx.extDir, "reverify-init-cache")
		initOut := filepath.Join(fx.extDir, "reverify-init.dsse.json")
		var origRunID string
		{
			var out, errBuf bytes.Buffer
			code := run([]string{
				"attest", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
				"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
				"--scheduler-state", schedPath,
				"--result-cache", initCache,
				"--out", initOut,
				"--", "./...",
			}, nil, &out, &errBuf)
			if code != int(oath.ExitSuccess) {
				t.Fatalf("reverify setup attest expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
			}
			var sum attestSummary
			mustDecodeSingleJSON(t, out.Bytes(), &sum)
			origRunID = sum.RunID
		}

		// Point TWO overlapping callers at a BRAND-NEW empty external --result-cache!
		emptyCache := filepath.Join(fx.extDir, "reverify-empty-cache")
		outA := filepath.Join(fx.extDir, "reverify-a", "outA.dsse.json")
		outB := filepath.Join(fx.extDir, "reverify-b", "outB.dsse.json")
		var launches atomic.Int32
		ownerEntered := make(chan struct{})
		releaseOwner := make(chan struct{})
		restore := setAttestLaunchHook(func(runID string) {
			if launches.Add(1) == 1 {
				close(ownerEntered)
				<-releaseOwner
			}
		})
		defer restore()

		var (
			wg           sync.WaitGroup
			codeA, codeB int
			bufA, errA   bytes.Buffer
			bufB, errB   bytes.Buffer
		)
		wg.Add(1)
		go func() {
			defer wg.Done()
			codeA = run([]string{
				"attest", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
				"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
				"--scheduler-state", schedPath,
				"--result-cache", emptyCache,
				"--wait-timeout", "30s",
				"--out", outA,
				"--", "./...",
			}, nil, &bufA, &errA)
		}()
		<-ownerEntered

		wg.Add(1)
		go func() {
			defer wg.Done()
			codeB = run([]string{
				"attest", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
				"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
				"--scheduler-state", schedPath,
				"--result-cache", emptyCache,
				"--wait-timeout", "30s",
				"--out", outB,
				"--", "./...",
			}, nil, &bufB, &errB)
		}()
		time.Sleep(150 * time.Millisecond)
		close(releaseOwner)
		wg.Wait()
		restore()

		if codeA != int(oath.ExitSuccess) || codeB != int(oath.ExitSuccess) {
			t.Fatalf("overlapping cache-miss reverify failed: codeA=%d outA=%s errA=%s | codeB=%d outB=%s errB=%s",
				codeA, bufA.String(), errA.String(), codeB, bufB.String(), errB.String())
		}
		if launches.Load() != 1 {
			t.Fatalf("Blocker 1 REGRESSION: expected EXACTLY 1 launch for overlapping cache-miss re-verification after sealed pass, got %d", launches.Load())
		}
		var sumA, sumB attestSummary
		mustDecodeSingleJSON(t, bufA.Bytes(), &sumA)
		mustDecodeSingleJSON(t, bufB.Bytes(), &sumB)
		if sumA.RunID == "" || sumA.RunID == origRunID || sumA.RunID != sumB.RunID {
			t.Fatalf("expected both callers to share ONE fresh reverify RunID != %q, got A=%q B=%q", origRunID, sumA.RunID, sumB.RunID)
		}
		if sumA.Reused || !sumB.Reused {
			t.Fatalf("expected reverify owner Reused=false and waiter Reused=true, got A=%v B=%v", sumA.Reused, sumB.Reused)
		}
		// Scheduler must now record BOTH the original pass and the re-verification attempt, with ActiveWorkers==0.
		effV2, _, pol, _, _ := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, c1, "go-core", "contract", "gotest-tier2", []string{"./..."}, []string{"example.com/item1"}, []string{"example.com/item1/TestOK"})
		keyC1 := runner.GroupKey{ProjectID: pol.ProjectID, EffectiveInputDigest: effV2, Profile: "go-core", Purpose: "contract", Group: "commit:" + c1}
		psCheck, err := runner.NewPersistentGroupScheduler(schedPath, 2, 1)
		if err != nil {
			t.Fatal(err)
		}
		if psCheck.ActiveWorkers() != 0 {
			t.Fatalf("expected ActiveWorkers=0 after reverify completion, got %d", psCheck.ActiveWorkers())
		}
		snap, ok := psCheck.Snapshot(keyC1)
		if !ok || len(snap.Attempts) != 2 || snap.ActiveRunID != sumA.RunID {
			t.Fatalf("expected scheduler to record 2 attempts ending at %q, got ok=%v snap=%+v", sumA.RunID, ok, snap)
		}
		// Both outputs pass B2 gate cleanly.
		absentAssign := filepath.Join(fx.extDir, "absent-assign-reverify.json")
		writeFile(t, absentAssign, []byte(`{"snapshot_id":"s-rev","authoritative_lookup":true,"authoritative_absent":true}`))
		for i, outDir := range []string{filepath.Dir(outA), filepath.Dir(outB)} {
			var gOut, gErr bytes.Buffer
			gCode := run([]string{
				"gate", "--mode", "B2", "--json",
				"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
				"--assignments", absentAssign,
				"--outcomes-dir", outDir,
				"--scheduler-state", schedPath,
			}, nil, &gOut, &gErr)
			if gCode != int(oath.ExitSuccess) {
				t.Fatalf("gate check for reverify caller #%d failed: exit=%d out=%s err=%s", i+1, gCode, gOut.String(), gErr.String())
			}
		}
		// Explicit sequential --no-cache still performs a fresh cold run (attempt #3, Reused=false).
		var coldLaunches atomic.Int32
		restoreCold := setAttestLaunchHook(func(runID string) { coldLaunches.Add(1) })
		defer restoreCold()
		var coldOut, coldErr bytes.Buffer
		coldCode := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", emptyCache,
			"--no-cache",
			"--", "./...",
		}, nil, &coldOut, &coldErr)
		restoreCold()
		if coldCode != int(oath.ExitSuccess) || coldLaunches.Load() != 1 {
			t.Fatalf("explicit --no-cache cold reverify failed: code=%d launches=%d out=%s err=%s", coldCode, coldLaunches.Load(), coldOut.String(), coldErr.String())
		}
		var coldSum attestSummary
		mustDecodeSingleJSON(t, coldOut.Bytes(), &coldSum)
		if coldSum.Reused || coldSum.RunID == sumA.RunID {
			t.Fatalf("explicit --no-cache must produce fresh non-reused runID, got %+v", coldSum)
		}
	}
}

// TestIssue1_Item2_PersistentFailurePreservationGateBlockingAndB27f332Upgrade verifies:
//  1. Exact failing C on repeat with a fresh --outcomes-dir re-emits the verified signed failing DSSE
//     with zero re-execution so `oath gate` exits 1 (failed/required_case_failed) instead of exit 2.
//  2. Separated failing DSSE can NEVER be used as passing reuse.
//  3. Metadata-only amended C' != C (identical tree) keeps DSSE strictly bound to C (R45),
//     blocks via read-only `oath gate --scheduler-state` with exit 1 linking originating run_id
//     (and persists into R43 history), and fails closed on missing/unreadable/symlinked --scheduler-state.
//  4. b27f332 upgrade migration covers BOTH:
//     (a) b27f332 failure on C -> upgrade -> C (migrates to V2 with provenance, exit 1) -> amended C' (hits V2, exit 1)
//     (b) b27f332 failure on C -> upgrade -> FIRST post-upgrade request is ALREADY amended C' -> fail closed exit 2 (0 launches)!
func TestIssue1_Item2_PersistentFailurePreservationGateBlockingAndB27f332Upgrade(t *testing.T) {
	fx := setupIssue1Fixture(t, "github.com/acme/issue1-item2", 4, nil, []oath.InventoryCase{{
		ID:      "example.com/item2/TestCase",
		Suite:   "example.com/item2",
		Leaf:    "TestCase",
		Purpose: "contract",
		Profile: "go-core",
	}}, map[string]string{
		"go.mod":       "module example.com/item2\n\ngo 1.21\n",
		"case_test.go": "package item2\nimport \"testing\"\nfunc TestCase(t *testing.T) {}\n",
	})

	absentAssign := filepath.Join(fx.extDir, "absent-assign.json")
	writeFile(t, absentAssign, []byte(`{"snapshot_id":"s-item2","authoritative_lookup":true,"authoritative_absent":true}`))

	// Create failing commit C, metadata-only amended C' (same tree, different SHA), and passing commit C_pass.
	runGitCmd(t, fx.repoDir, "checkout", "-b", "bug-c", fx.baseOID)
	writeFile(t, filepath.Join(fx.repoDir, "case_test.go"), []byte("package item2\nimport \"testing\"\nfunc TestCase(t *testing.T) { t.Fatal(\"genuine domain failure\") }\n"))
	runGitCmd(t, fx.repoDir, "add", "case_test.go")
	runGitCmd(t, fx.repoDir, "commit", "-m", "buggy commit C")
	failC := runGitCmd(t, fx.repoDir, "rev-parse", "HEAD")

	runGitCmd(t, fx.repoDir, "commit", "--amend", "-m", "amended metadata-only commit C-prime")
	failCPrime := runGitCmd(t, fx.repoDir, "rev-parse", "HEAD")
	if failC == failCPrime {
		t.Fatal("expected distinct SHAs for failC and failCPrime")
	}

	runGitCmd(t, fx.repoDir, "checkout", "-b", "pass-c", fx.baseOID)
	writeFile(t, filepath.Join(fx.repoDir, "case_test.go"), []byte("package item2\nimport \"testing\"\nfunc TestCase(t *testing.T) { _ = 42 }\n"))
	runGitCmd(t, fx.repoDir, "add", "case_test.go")
	runGitCmd(t, fx.repoDir, "commit", "-m", "passing commit C_pass")
	passC := runGitCmd(t, fx.repoDir, "rev-parse", "HEAD")
	runGitCmd(t, fx.repoDir, "checkout", "main")

	schedPath := filepath.Join(fx.extDir, "sched-item2.json")
	bindStorePath := filepath.Join(fx.extDir, "binding-item2.json")

	// 1. Run 1 on failing C -> launches ONCE, exits 1, stores verified failing DSSE in separated failures/ store.
	var launches atomic.Int32
	restore := setAttestLaunchHook(func(runID string) { launches.Add(1) })
	defer restore()

	dir1 := filepath.Join(fx.extDir, "outcomes-run1")
	if err := os.MkdirAll(dir1, 0o700); err != nil {
		t.Fatal(err)
	}
	var origFailRunID string
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failC,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--out", filepath.Join(dir1, "gotest.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("Run 1 failing attest expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		origFailRunID = sum.RunID
		if launches.Load() != 1 || origFailRunID == "" {
			t.Fatalf("expected 1 launch and non-empty run_id, got launches=%d runID=%q", launches.Load(), origFailRunID)
		}
	}

	// 2. Run 2 on exact C with BRAND-NEW empty --outcomes-dir -> ZERO re-execution, verified failing DSSE re-emitted,
	//    and `oath gate` exits 1 (failed/required_case_failed) instead of exit 2!
	dir2 := filepath.Join(fx.extDir, "outcomes-run2-fresh")
	if err := os.MkdirAll(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failC,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--out", filepath.Join(dir2, "gotest.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("Run 2 repeat failing attest expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if launches.Load() != 1 {
			t.Fatalf("Item 2 REGRESSION: repeat on failing C re-launched tests (launches=%d, want 1)", launches.Load())
		}
		if sum.RunID != origFailRunID || !sum.Reused {
			t.Fatalf("expected repeat on exact failing C to preserve RunID=%q and Reused=true, got %+v", origFailRunID, sum)
		}
		if _, err := os.Stat(filepath.Join(dir2, "gotest.dsse.json")); err != nil {
			t.Fatalf("expected re-emitted verified failing DSSE in fresh outcomes dir: %v", err)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failC,
			"--assignments", absentAssign,
			"--outcomes-dir", dir2,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("Item 2 REGRESSION: gate on fresh --outcomes-dir for repeat C expected exit 1 (failed), got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var sum oath.CLISummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Status != oath.StatusFailed || sum.Reason != oath.ReasonRequiredCaseFailed {
			t.Fatalf("unexpected gate summary for repeat C: %+v", sum)
		}
	}

	// Verify failing DSSE lives strictly in failures/ (NOT in passing reuse cache) and cannot be abused as passing reuse.
	failSubEntries, err := os.ReadDir(filepath.Join(schedPath+".outcomes", "failures"))
	if err != nil || len(failSubEntries) != 1 {
		t.Fatalf("expected 1 entry in separated failures/ store, got len=%d err=%v", len(failSubEntries), err)
	}
	topEntries, err := os.ReadDir(schedPath + ".outcomes")
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range topEntries {
		if strings.HasSuffix(ent.Name(), ".dsse.json") {
			t.Fatalf("SECURITY REGRESSION: failing DSSE leaked into passing reuse cache root: %s", ent.Name())
		}
	}

	// 3. Metadata-only amended C' != C (identical tree):
	//    - attest exits 1 (0 launches, originating RunID) WITHOUT forging/rebinding C's DSSE onto C' (R45)!
	//    - gate --scheduler-state (on a 0500 read-only dir!) exits 1 (failed/required_case_failed), links origFailRunID, and records R43 history!
	dir3 := filepath.Join(fx.extDir, "outcomes-cprime")
	if err := os.MkdirAll(dir3, 0o700); err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failCPrime,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--out", filepath.Join(dir3, "gotest.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("attest on amended C' expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if launches.Load() != 1 {
			t.Fatalf("amended C' must NOT re-execute tests (launches=%d, want 1)", launches.Load())
		}
		if _, statErr := os.Stat(filepath.Join(dir3, "gotest.dsse.json")); !os.IsNotExist(statErr) {
			t.Fatalf("R45 REGRESSION: attest wrote a DSSE outcome for amended C' != C without running C'!")
		}
	}
	// Copy schedPath into a 0500 read-only directory to prove `gate --scheduler-state` is strictly read-only.
	roSchedDir := filepath.Join(fx.extDir, "ro-sched")
	if err := os.MkdirAll(roSchedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rawSched, err := os.ReadFile(schedPath)
	if err != nil {
		t.Fatal(err)
	}
	roSchedPath := filepath.Join(roSchedDir, "scheduler.json")
	writeFile(t, roSchedPath, rawSched)
	if err := os.Chmod(roSchedDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roSchedDir, 0o700) }()

	evalCPrimePath := filepath.Join(fx.extDir, "eval-cprime.json")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failCPrime,
			"--assignments", absentAssign,
			"--outcomes-dir", dir3,
			"--scheduler-state", roSchedPath,
			"--binding-store", bindStorePath,
			"--out-eval", evalCPrimePath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("gate --scheduler-state on amended C' expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if _, lockErr := os.Lstat(roSchedPath + ".lock"); !os.IsNotExist(lockErr) {
			t.Fatal("gate --scheduler-state unexpectedly created a .lock file")
		}
		rawEval, err := os.ReadFile(evalCPrimePath)
		if err != nil {
			t.Fatalf("read eval-cprime.json: %v", err)
		}
		var ev oath.GateEvaluation
		mustDecodeSingleJSON(t, rawEval, &ev)
		if ev.Status != oath.StatusFailed || ev.ReasonCode != oath.ReasonRequiredCaseFailed {
			t.Fatalf("unexpected GateEvaluation for C': %+v", ev)
		}
		linked := false
		for _, ob := range ev.OpenObligations {
			if ob.ID == origFailRunID && ob.Kind == "persistent_domain_failure" {
				linked = true
			}
		}
		if !linked {
			t.Fatalf("expected GateEvaluation OpenObligations to link originating run_id %q, got %+v", origFailRunID, ev.OpenObligations)
		}
	}

	// 4. Missing or unreadable/symlinked --scheduler-state MUST NOT grant admission even for a passing commit!
	passDir := filepath.Join(fx.extDir, "pass-outcomes")
	if err := os.MkdirAll(passDir, 0o700); err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--out", filepath.Join(passDir, "pass.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("attest passC expected exit 0, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}
	// Missing --scheduler-state -> exit 2 (NEVER eligible!), AND preserves higher-precedence StatusStale (exit 4)!
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--assignments", absentAssign,
			"--outcomes-dir", passDir,
			"--scheduler-state", filepath.Join(fx.extDir, "does-not-exist-scheduler.json"),
		}, nil, &out, &errBuf)
		if code != int(oath.ExitIncomplete) {
			t.Fatalf("missing --scheduler-state MUST block admission with exit 2, got %d out=%s", code, out.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--live-head", passC,
			"--assignments", absentAssign,
			"--outcomes-dir", passDir,
			"--scheduler-state", filepath.Join(fx.extDir, "does-not-exist-scheduler.json"),
		}, nil, &out, &errBuf)
		if code != int(oath.ExitStale) {
			t.Fatalf("ISSUE1-P1-1 REGRESSION: missing --scheduler-state must preserve higher-precedence StatusStale (exit 4), got %d out=%s", code, out.String())
		}
	}
	// Symlinked --scheduler-state -> exit 5 (PolicyViolation, NEVER eligible!).
	{
		symSched := filepath.Join(fx.extDir, "sym-gate-sched.json")
		if err := os.Symlink(schedPath, symSched); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--assignments", absentAssign,
			"--outcomes-dir", passDir,
			"--scheduler-state", symSched,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitPolicyViolation) {
			t.Fatalf("symlinked --scheduler-state MUST fail closed with exit 5, got %d out=%s", code, out.String())
		}
	}
	// Valid --scheduler-state on passing commit passC (different tree!) -> admits eligible (exit 0)!
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--assignments", absentAssign,
			"--outcomes-dir", passDir,
			"--scheduler-state", roSchedPath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("passing commit with distinct tree should admit cleanly with --scheduler-state: exit=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}

	// 5. b27f332 upgrade migration tests (BOTH upgrade paths!):
	_, v1DigestC, polLoaded, _, _ := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, failC, "go-core", "contract", "gotest-tier2", []string{"./..."}, []string{"example.com/item2"}, []string{"example.com/item2/TestCase"})
	const legacyRunID = "attest-b27f332-legacy-99"
	b27f332State := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [],
  "persistent_failures": [
    {
      "project_id": %q,
      "effective_input_digest": %q,
      "run_id": %q
    }
  ]
}`, polLoaded.ProjectID, v1DigestC, legacyRunID)

	// Path A: b27f332 failure on C -> upgrade -> request on C (promotes to V2 with provenance, exit 1, 0 launches) -> request on C' (hits V2, exit 1, 0 launches)!
	launchesBeforeMig := launches.Load()
	migPathA := filepath.Join(fx.extDir, "b27f332-path-a.json")
	writeFile(t, migPathA, []byte(b27f332State))
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failC,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", migPathA,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("b27f332 Path A request on C expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.RunID != legacyRunID || launches.Load() != launchesBeforeMig {
			t.Fatalf("b27f332 Path A on C expected legacyRunID=%q and 0 launches, got runID=%q launches=%d", legacyRunID, sum.RunID, launches.Load()-launchesBeforeMig)
		}
		// Verify provenance on disk.
		_, pfs, err := runner.LoadSchedulerSnapshot(migPathA)
		if err != nil || len(pfs) != 1 || pfs[0].DigestVersion != 2 || pfs[0].MigratedFromDigest != v1DigestC {
			t.Fatalf("expected migrated V2 provenance in %s, got pfs=%+v err=%v", migPathA, pfs, err)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failCPrime,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", migPathA,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("b27f332 Path A amended C' expected exit 1 (V2 hit), got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.RunID != legacyRunID || launches.Load() != launchesBeforeMig {
			t.Fatalf("b27f332 Path A amended C' expected legacyRunID=%q and 0 launches, got runID=%q launches=%d", legacyRunID, sum.RunID, launches.Load()-launchesBeforeMig)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failCPrime,
			"--assignments", absentAssign,
			"--outcomes-dir", dir3,
			"--scheduler-state", migPathA,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("b27f332 Path A gate on C' expected exit 1, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}

	// Path B: b27f332 failure on C -> upgrade -> FIRST post-upgrade request is ALREADY amended C'!
	// V1 lookup from C' alone cannot match old C -> MUST stay blocked fail-closed for reconciliation (exit 2, 0 launches)!
	migPathB := filepath.Join(fx.extDir, "b27f332-path-b.json")
	writeFile(t, migPathB, []byte(b27f332State))
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failCPrime,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", migPathB,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitIncomplete) {
			t.Fatalf("b27f332 Path B direct amended C' MUST fail closed with exit 2 for reconciliation, got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if launches.Load() != launchesBeforeMig {
			t.Fatalf("b27f332 Path B direct amended C' MUST NOT launch tests (launches=%d)", launches.Load()-launchesBeforeMig)
		}
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Status != oath.StatusInconclusive || sum.Reason != oath.ReasonIncompleteExecution || sum.RunID != legacyRunID {
			t.Fatalf("unexpected b27f332 Path B attest summary: %+v", sum)
		}
	}
	// Gate on unmigrated b27f332 state MUST also fail closed (exit 2, NEVER admit even with passing outcomes)!
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--assignments", absentAssign,
			"--outcomes-dir", passDir,
			"--scheduler-state", migPathB,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitIncomplete) {
			t.Fatalf("b27f332 Path B gate with unresolved legacy failure MUST block admission (exit 2), got %d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}

	// 6. Blocker 2 regression: mixed b27f332 + 3264f44 history on the same scheduler!
	//    Fail C on b27f332 (v1DigestC -> runB27), then on 3264f44 (v2DigestC -> run326) in one schema_version 1 file.
	//    Check C twice on current CLI -> BOTH proven matches reconciled atomically retaining BOTH runs,
	//    and then a corrected passing tree (passC) MUST succeed (exit 0) in BOTH attest and gate!
	v2DigestC, _, _, _, _ := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, failC, "go-core", "contract", "gotest-tier2", []string{"./..."}, []string{"example.com/item2"}, []string{"example.com/item2/TestCase"})
	const (
		mixedB27Run = "attest-mixed-b27f332-1"
		mixed326Run = "attest-mixed-3264f44-2"
	)
	mixedState := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 2,
  "groups": [
    {
      "key": {"ProjectID":%q,"EffectiveInputDigest":%q,"Profile":"go-core","Purpose":"contract","Group":"grp-main"},
      "active_run_id": %q,
      "attempts": [{"run_id":%q,"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{},"case_events":{},"case_verdicts":{}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {},
      "superseded_run_ids": {}
    },
    {
      "key": {"ProjectID":%q,"EffectiveInputDigest":%q,"Profile":"go-core","Purpose":"contract","Group":"commit:%s"},
      "active_run_id": %q,
      "attempts": [{"run_id":%q,"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{},"case_events":{},"case_verdicts":{}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {},
      "superseded_run_ids": {}
    }
  ],
  "persistent_failures": [
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q},
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q}
  ]
}`, polLoaded.ProjectID, v1DigestC, mixedB27Run, mixedB27Run,
		polLoaded.ProjectID, v2DigestC, failC, mixed326Run, mixed326Run,
		polLoaded.ProjectID, v1DigestC, mixedB27Run,
		polLoaded.ProjectID, v2DigestC, mixed326Run)

	mixedSchedPath := filepath.Join(fx.extDir, "mixed-b27-326.json")
	writeFile(t, mixedSchedPath, []byte(mixedState))
	launchesBeforeMixed := launches.Load()
	for checkNum := 1; checkNum <= 2; checkNum++ {
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failC,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", mixedSchedPath,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("mixed upgrade check #%d on C expected exit 1, got %d out=%s err=%s", checkNum, code, out.String(), errBuf.String())
		}
		if launches.Load() != launchesBeforeMixed {
			t.Fatalf("mixed upgrade check #%d on C must not execute tests", checkNum)
		}
	}
	// Verify unified V2 record retains BOTH runs, true originating_commit=failC, and ZERO unresolved legacy entries.
	_, mixedPFs, err := runner.LoadSchedulerSnapshot(mixedSchedPath)
	if err != nil || len(mixedPFs) != 1 || mixedPFs[0].DigestVersion != 2 || mixedPFs[0].OriginatingCommit != failC {
		t.Fatalf("expected 1 reconciled V2 failure with OriginatingCommit=%q, got %+v err=%v", failC, mixedPFs, err)
	}
	retainedRuns := append([]string{mixedPFs[0].OriginatingRunID}, mixedPFs[0].RelatedRunIDs...)
	hasM1, hasM2 := false, false
	for _, r := range retainedRuns {
		if r == mixedB27Run {
			hasM1 = true
		}
		if r == mixed326Run {
			hasM2 = true
		}
	}
	if !hasM1 || !hasM2 {
		t.Fatalf("mixed upgrade MUST retain both %q and %q, got %v", mixedB27Run, mixed326Run, retainedRuns)
	}
	// Corrected passing tree (passC) MUST now pass BOTH attest and gate with exit 0 (no exit-2 stall)!
	fixedOutDir := filepath.Join(fx.extDir, "mixed-fixed-outcomes")
	if err := os.MkdirAll(fixedOutDir, 0o700); err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", mixedSchedPath,
			"--out", filepath.Join(fixedOutDir, "fixed.dsse.json"),
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("Blocker 2 REGRESSION: corrected tree attest after mixed upgrade stalled with exit=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", passC,
			"--assignments", absentAssign,
			"--outcomes-dir", fixedOutDir,
			"--scheduler-state", mixedSchedPath,
		}, nil, &out, &errBuf)
		if code != int(oath.ExitSuccess) {
			t.Fatalf("Blocker 2 REGRESSION: corrected tree gate after mixed upgrade stalled with exit=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
	}

	// 7. Blocker 2b regression: upgrading 3264f44 directly on metadata-only C' MUST derive OriginatingCommit=failC
	//    from the recorded group (or leave it "" when absent) — NEVER recording failCPrime as origin!
	{
		s326WithGroup := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [
    {
      "key": {"ProjectID":%q,"EffectiveInputDigest":%q,"Profile":"go-core","Purpose":"contract","Group":"commit:%s"},
      "active_run_id": %q,
      "attempts": [{"run_id":%q,"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{},"case_events":{},"case_verdicts":{}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {},
      "superseded_run_ids": {}
    }
  ],
  "persistent_failures": [
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q}
  ]
}`, polLoaded.ProjectID, v2DigestC, failC, mixed326Run, mixed326Run, polLoaded.ProjectID, v2DigestC, mixed326Run)
		pWith := filepath.Join(fx.extDir, "s326-direct-cprime-with-group.json")
		writeFile(t, pWith, []byte(s326WithGroup))
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failCPrime,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", pWith,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code != int(oath.ExitFailed) {
			t.Fatalf("3264f44 direct C' upgrade expected exit 1, got %d out=%s", code, out.String())
		}
		_, pfs, err := runner.LoadSchedulerSnapshot(pWith)
		if err != nil || len(pfs) != 1 || pfs[0].OriginatingCommit != failC {
			t.Fatalf("Blocker 2b REGRESSION: expected OriginatingCommit=%q derived from recorded group, got %+v err=%v", failC, pfs, err)
		}

		s326NoGroup := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [],
  "persistent_failures": [
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q}
  ]
}`, polLoaded.ProjectID, v2DigestC, mixed326Run)
		pWithout := filepath.Join(fx.extDir, "s326-direct-cprime-no-group.json")
		writeFile(t, pWithout, []byte(s326NoGroup))
		out.Reset()
		errBuf.Reset()
		code2 := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", failCPrime,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", pWithout,
			"--", "./...",
		}, nil, &out, &errBuf)
		if code2 != int(oath.ExitFailed) {
			t.Fatalf("3264f44 no-group direct C' upgrade expected exit 1, got %d out=%s", code2, out.String())
		}
		_, pfs2, err := runner.LoadSchedulerSnapshot(pWithout)
		if err != nil || len(pfs2) != 1 || pfs2[0].OriginatingCommit != "" {
			t.Fatalf("Blocker 2b REGRESSION: without recorded group OriginatingCommit MUST remain unknown (\"\"), got %+v err=%v", pfs2, err)
		}
	}
}

// TestIssue1_Item3_ApprovalDeliveryDuplicateOneStartAndChangedBaseHead_R43 verifies:
//  1. Waiting (B1, C1) with completed independent group (`go-indep`) blocks with review_required (exit 3)
//     before starting the approval-gated dependent group (`go-dep`).
//  2. Trusted approval delivery for (B1, C1) reuses completed `go-indep` (0 extra launches), starts newly
//     permitted `go-dep` EXACTLY ONCE (1 launch), and admits eligible (exit 0) without publishing.
//  3. Duplicate approval delivery for the same (B1, C1) reuses BOTH groups (0 extra launches for either).
//  4. Changed base (B2 != B1) rejects stale (B1, C1) with exit 4 (stale / head_advanced).
//  5. Changed head (C2 != C1) requires a fresh approval (old C1 approval -> exit 3 review_required) and
//     fresh verification (no R45 positive reuse from C1), then admits separately once C2 is approved.
func TestIssue1_Item3_ApprovalDeliveryDuplicateOneStartAndChangedBaseHead_R43(t *testing.T) {
	fx := setupIssue1Fixture(t, "github.com/acme/issue1-item3", 4, []string{"go-indep", "go-dep"}, []oath.InventoryCase{
		{
			ID:      "example.com/item3/pkg_indep/TestIndep",
			Suite:   "example.com/item3/pkg_indep",
			Leaf:    "TestIndep",
			Purpose: "contract",
			Profile: "go-indep",
		},
		{
			ID:      "example.com/item3/pkg_dep/TestDep",
			Suite:   "example.com/item3/pkg_dep",
			Leaf:    "TestDep",
			Purpose: "contract",
			Profile: "go-dep",
		},
	}, map[string]string{
		"go.mod":                   "module example.com/item3\n\ngo 1.21\n",
		"specs/contract.md":        "# Contract v1\n",
		"pkg_indep/indep_test.go":  "package pkg_indep\nimport \"testing\"\nfunc TestIndep(t *testing.T) {}\n",
		"pkg_dep/dep_test.go":      "package pkg_dep\nimport \"testing\"\nfunc TestDep(t *testing.T) {}\n",
	})

	// Candidate C1 modifies specs/contract.md (requires human review approval!) plus implementation.
	runGitCmd(t, fx.repoDir, "checkout", "-b", "pr-11", fx.baseOID)
	writeFile(t, filepath.Join(fx.repoDir, "specs", "contract.md"), []byte("# Contract v2 (C1)\n"))
	writeFile(t, filepath.Join(fx.repoDir, "pkg_indep", "indep_test.go"), []byte("package pkg_indep\nimport \"testing\"\nfunc TestIndep(t *testing.T) { _ = 1 }\n"))
	runGitCmd(t, fx.repoDir, "add", ".")
	runGitCmd(t, fx.repoDir, "commit", "-m", "candidate C1 touches spec")
	c1 := runGitCmd(t, fx.repoDir, "rev-parse", "HEAD")

	// Candidate C2 updates head on the same PR branch (different head SHA).
	writeFile(t, filepath.Join(fx.repoDir, "specs", "contract.md"), []byte("# Contract v3 (C2)\n"))
	writeFile(t, filepath.Join(fx.repoDir, "pkg_dep", "dep_test.go"), []byte("package pkg_dep\nimport \"testing\"\nfunc TestDep(t *testing.T) { _ = 2 }\n"))
	runGitCmd(t, fx.repoDir, "add", ".")
	runGitCmd(t, fx.repoDir, "commit", "-m", "candidate C2 updates spec and dep")
	c2 := runGitCmd(t, fx.repoDir, "rev-parse", "HEAD")

	// Advance base on a separate commit B2 (kept off main until Step 4 staleness check).
	runGitCmd(t, fx.repoDir, "checkout", "-b", "base-b2", fx.baseOID)
	writeFile(t, filepath.Join(fx.repoDir, "README.md"), []byte("base moved to B2\n"))
	runGitCmd(t, fx.repoDir, "add", "README.md")
	runGitCmd(t, fx.repoDir, "commit", "-m", "base B2")
	b2 := runGitCmd(t, fx.repoDir, "rev-parse", "HEAD")
	runGitCmd(t, fx.repoDir, "checkout", "main")

	// Compute exact parent & candidate spec digests so trusted GitHub PR approvals
	// carry authentic oath-spec-assignment blocks bound to exact (B1, C1) or (B1, C2).
	_, _, _, _, baseSpecDig := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, fx.baseOID, "go-indep", "contract", "gotest-tier2", []string{"./pkg_indep"}, []string{"example.com/item3/pkg_indep"}, []string{"example.com/item3/pkg_indep/TestIndep"})
	_, _, _, _, c1SpecDig := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, c1, "go-indep", "contract", "gotest-tier2", []string{"./pkg_indep"}, []string{"example.com/item3/pkg_indep"}, []string{"example.com/item3/pkg_indep/TestIndep"})
	_, _, _, _, c2SpecDig := computeV2EffDigestForTest(t, fx.repoDir, fx.baseOID, c2, "go-indep", "contract", "gotest-tier2", []string{"./pkg_indep"}, []string{"example.com/item3/pkg_indep"}, []string{"example.com/item3/pkg_indep/TestIndep"})

	// Controlled mock GitHub PR #11 server tracking head SHA, approved commit SHA, and approved effective spec digest.
	var (
		prMu               sync.Mutex
		prHeadSHA          = c1
		prBaseSHA          = fx.baseOID
		approvedCommit     = ""
		approvedSpecDigest = ""
		reviewEventSeq     = 100
	)
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prMu.Lock()
		head := prHeadSHA
		base := prBaseSHA
		appCommit := approvedCommit
		appSpec := approvedSpecDigest
		revID := reviewEventSeq
		prMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/item3/pulls/11"):
			_, _ = fmt.Fprintf(w, `{"number":11,"state":"open","merged":false,"user":{"login":"dev"},"head":{"sha":%q,"ref":"pr-11"},"base":{"sha":%q,"ref":"main"},"updated_at":"2027-01-01T12:00:00Z"}`, head, base)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/item3/pulls/11/reviews"):
			if appCommit != "" {
				rec := oath.AssignmentRecord{
					Key: oath.AssignmentKey{
						Provider:  "github",
						ProjectID: fx.pol.ProjectID,
						TargetRef: "refs/heads/main",
						ChangeID:  "pr-11/spec/publisher@acme.dev",
					},
					Scope:                "refs/heads/main",
					Revision:             1,
					State:                oath.AssignmentApproved,
					Actor:                "publisher@acme.dev",
					ActorRole:            "publisher",
					EventID:              fmt.Sprintf("gh-review-11-%d", revID),
					ParentSpecDigest:     baseSpecDig,
					ProposalDigest:       appSpec,
					EffectiveSpecDigest:  appSpec,
					CanonicalDeltaDigest: "delta-" + appCommit[:12],
					RenderedRevisionHash: "render-" + appCommit[:12],
				}
				payload, err := review.AssignmentApprovalPayload(rec)
				if err != nil {
					t.Errorf("AssignmentApprovalPayload: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				sig, err := receipt.SignSSHSIG(fx.pubPriv, oath.SSHSIGNamespaceApproval, payload)
				if err != nil {
					t.Errorf("SignSSHSIG: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				blkRaw, _ := json.Marshal(map[string]string{
					"scope":                  rec.Scope,
					"parent_spec_digest":     rec.ParentSpecDigest,
					"proposal_digest":        rec.ProposalDigest,
					"effective_spec_digest":  rec.EffectiveSpecDigest,
					"canonical_delta_digest": rec.CanonicalDeltaDigest,
					"rendered_revision_hash": rec.RenderedRevisionHash,
					"authorization_proof":    string(sig),
				})
				body := "Approved spec transition\n<!-- oath-spec-assignment " + string(blkRaw) + " -->"
				revResp := []map[string]any{{
					"id":           revID,
					"state":        "APPROVED",
					"body":         body,
					"commit_id":    appCommit,
					"submitted_at": "2027-01-01T12:05:00Z",
					"user":         map[string]any{"login": "publisher@acme.dev"},
				}}
				_ = json.NewEncoder(w).Encode(revResp)
				return
			}
			_, _ = fmt.Fprintf(w, `[{"id":100,"state":"CHANGES_REQUESTED","body":"Needs spec approval","commit_id":%q,"submitted_at":"2027-01-01T12:01:00Z","user":{"login":"publisher@acme.dev"}}]`, head)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ghSrv.Close()

	schedPath := filepath.Join(fx.extDir, "sched-item3.json")
	cacheDir := filepath.Join(fx.extDir, "cache-item3")
	bindStorePath := filepath.Join(fx.extDir, "binding-item3.json")

	var (
		totalLaunches atomic.Int32
		indepLaunches atomic.Int32
		depLaunches   atomic.Int32
		activeProfile atomic.Value
	)
	activeProfile.Store("")
	restore := setAttestLaunchHook(func(runID string) {
		totalLaunches.Add(1)
		switch activeProfile.Load().(string) {
		case "go-indep":
			indepLaunches.Add(1)
		case "go-dep":
			depLaunches.Add(1)
		}
	})
	defer restore()

	runGroupAttest := func(candOID, profile, pkg, outFile string) (int, attestSummary) {
		activeProfile.Store(profile)
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", candOID,
			"--profile", profile,
			"--key", fx.verKeyPath, "--key-id", fx.verKeyID,
			"--scheduler-state", schedPath,
			"--result-cache", cacheDir,
			"--out", outFile,
			"--", pkg,
		}, nil, &out, &errBuf)
		var sum attestSummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		return code, sum
	}

	// Step 1: Waiting (B1, C1) — independent group `go-indep` completes ONCE; gate blocks with review_required (exit 3) before `go-dep` starts.
	waitOutcomes := filepath.Join(fx.extDir, "step1-outcomes")
	if err := os.MkdirAll(waitOutcomes, 0o700); err != nil {
		t.Fatal(err)
	}
	code, sumIndep1 := runGroupAttest(c1, "go-indep", "./pkg_indep", filepath.Join(waitOutcomes, "indep.dsse.json"))
	if code != int(oath.ExitSuccess) || sumIndep1.Reused || indepLaunches.Load() != 1 {
		t.Fatalf("Step 1 go-indep expected fresh exit 0 (launches=1), got code=%d sum=%+v indepLaunches=%d", code, sumIndep1, indepLaunches.Load())
	}
	{
		var out, errBuf bytes.Buffer
		gCode := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
			"--outcomes-dir", waitOutcomes,
			"--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11", "--github-api-url", ghSrv.URL,
			"--scheduler-state", schedPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if gCode != int(oath.ExitReviewRequired) {
			t.Fatalf("Step 1 waiting gate expected exit 3 (review_required), got %d out=%s err=%s", gCode, out.String(), errBuf.String())
		}
		if depLaunches.Load() != 0 {
			t.Fatalf("dependent group go-dep must not have launched before approval; got %d", depLaunches.Load())
		}
	}

	// Step 2: Trusted approval delivery for (B1, C1) -> reuses `go-indep` (0 extra launches), starts `go-dep` EXACTLY ONCE, gate exits 0 (eligible), main ref unchanged (publish opt-in/off)!
	prMu.Lock()
	approvedCommit = c1
	approvedSpecDigest = c1SpecDig
	reviewEventSeq = 201
	prMu.Unlock()

	resumedOutcomes1 := filepath.Join(fx.extDir, "step2-resumed-outcomes")
	if err := os.MkdirAll(resumedOutcomes1, 0o700); err != nil {
		t.Fatal(err)
	}
	code, sumIndep2 := runGroupAttest(c1, "go-indep", "./pkg_indep", filepath.Join(resumedOutcomes1, "indep.dsse.json"))
	if code != int(oath.ExitSuccess) || !sumIndep2.Reused || indepLaunches.Load() != 1 {
		t.Fatalf("Step 2 approval resumption must REUSE go-indep (0 extra launches), got code=%d reused=%v indepLaunches=%d", code, sumIndep2.Reused, indepLaunches.Load())
	}
	code, sumDep1 := runGroupAttest(c1, "go-dep", "./pkg_dep", filepath.Join(resumedOutcomes1, "dep.dsse.json"))
	if code != int(oath.ExitSuccess) || sumDep1.Reused || depLaunches.Load() != 1 {
		t.Fatalf("Step 2 approval resumption must start go-dep EXACTLY ONCE, got code=%d reused=%v depLaunches=%d", code, sumDep1.Reused, depLaunches.Load())
	}
	receiptC1 := filepath.Join(fx.extDir, "receipt-c1.dsse.json")
	{
		var out, errBuf bytes.Buffer
		gCode := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
			"--outcomes-dir", resumedOutcomes1,
			"--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11", "--github-api-url", ghSrv.URL,
			"--scheduler-state", schedPath,
			"--binding-store", bindStorePath,
			"--out-receipt", receiptC1, "--receipt-key", fx.pubKeyPath, "--receipt-key-id", fx.pubKeyID,
		}, nil, &out, &errBuf)
		if gCode != int(oath.ExitSuccess) {
			t.Fatalf("Step 2 approved gate expected exit 0 (eligible), got %d out=%s err=%s", gCode, out.String(), errBuf.String())
		}
		// Publication stays opt-in/off: refs/heads/main MUST remain at baseOID!
		if headMain := runGitCmd(t, fx.repoDir, "rev-parse", "refs/heads/main"); headMain != fx.baseOID {
			t.Fatalf("expected refs/heads/main untouched (publish opt-in), got %s", headMain)
		}
	}

	// Step 3: Duplicate approval delivery for the SAME (B1, C1) -> ZERO extra launches for BOTH groups!
	prMu.Lock()
	reviewEventSeq = 202 // duplicate/re-delivered approval event for exact same C1
	prMu.Unlock()

	resumedOutcomesDup := filepath.Join(fx.extDir, "step3-dup-approval-outcomes")
	if err := os.MkdirAll(resumedOutcomesDup, 0o700); err != nil {
		t.Fatal(err)
	}
	code, sumIndepDup := runGroupAttest(c1, "go-indep", "./pkg_indep", filepath.Join(resumedOutcomesDup, "indep.dsse.json"))
	if code != int(oath.ExitSuccess) || !sumIndepDup.Reused || indepLaunches.Load() != 1 {
		t.Fatalf("Step 3 duplicate approval must reuse go-indep with 0 extra launches: code=%d reused=%v indepLaunches=%d", code, sumIndepDup.Reused, indepLaunches.Load())
	}
	code, sumDepDup := runGroupAttest(c1, "go-dep", "./pkg_dep", filepath.Join(resumedOutcomesDup, "dep.dsse.json"))
	if code != int(oath.ExitSuccess) || !sumDepDup.Reused || depLaunches.Load() != 1 {
		t.Fatalf("Step 3 duplicate approval must reuse go-dep with 0 extra launches: code=%d reused=%v depLaunches=%d", code, sumDepDup.Reused, depLaunches.Load())
	}
	if totalLaunches.Load() != 2 {
		t.Fatalf("Step 3 expected total launches == 2 (1 indep + 1 dep), got %d", totalLaunches.Load())
	}
	{
		var out, errBuf bytes.Buffer
		gCode := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
			"--outcomes-dir", resumedOutcomesDup,
			"--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11", "--github-api-url", ghSrv.URL,
			"--scheduler-state", schedPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if gCode != int(oath.ExitSuccess) {
			t.Fatalf("Step 3 duplicate approval gate expected exit 0, got %d out=%s err=%s", gCode, out.String(), errBuf.String())
		}
	}

	// Step 4: Changed base (B2 != B1) -> (B1, C1) MUST be rejected as stale / head_advanced (exit 4)!
	{
		var out, errBuf bytes.Buffer
		gCode := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c1,
			"--live-head", b2,
			"--outcomes-dir", resumedOutcomes1,
			"--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11", "--github-api-url", ghSrv.URL,
			"--scheduler-state", schedPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if gCode != int(oath.ExitStale) {
			t.Fatalf("Step 4 changed base B2 expected exit 4 (stale/head_advanced), got %d out=%s err=%s", gCode, out.String(), errBuf.String())
		}
		var sum oath.CLISummary
		mustDecodeSingleJSON(t, out.Bytes(), &sum)
		if sum.Status != oath.StatusStale || sum.Reason != oath.ReasonHeadAdvanced {
			t.Fatalf("Step 4 unexpected stale summary: %+v", sum)
		}
	}

	// Step 5: Changed head (C2 != C1) on PR #11:
	//   - Independent group `go-indep` runs fresh for C2 (reused=false per R45, no reuse from C1).
	//   - Dependent group `go-dep` MUST NOT start (0 launches for C2) while only stale C1 approval exists!
	//   - Gate on (B1, C2) exits 3 (review_required).
	//   - Once valid signed approval specifically for C2 arrives, resume reuses `go-indep` (0 extra launches),
	//     starts `go-dep` EXACTLY ONCE for C2 (depLaunches 1 -> 2), and admits eligible (exit 0).
	//   - Duplicate approval delivery for C2 starts ZERO extra runs for either group (indep=2, dep=2)!
	prMu.Lock()
	prHeadSHA = c2
	// approvedCommit STILL points to old c1 (NOT c2)!
	prMu.Unlock()

	c2WaitOutcomes := filepath.Join(fx.extDir, "step5-c2-wait-outcomes")
	if err := os.MkdirAll(c2WaitOutcomes, 0o700); err != nil {
		t.Fatal(err)
	}
	code, sumIndepC2 := runGroupAttest(c2, "go-indep", "./pkg_indep", filepath.Join(c2WaitOutcomes, "indep.dsse.json"))
	if code != int(oath.ExitSuccess) || sumIndepC2.Reused || indepLaunches.Load() != 2 {
		t.Fatalf("Step 5 changed head C2 must run fresh go-indep (no R45 reuse from C1): code=%d reused=%v indepLaunches=%d", code, sumIndepC2.Reused, indepLaunches.Load())
	}
	if depLaunches.Load() != 1 {
		t.Fatalf("Step 5 MUST have ZERO go-dep starts for C2 before valid C2 approval; got depLaunches=%d", depLaunches.Load())
	}
	{
		var out, errBuf bytes.Buffer
		gCode := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c2,
			"--outcomes-dir", c2WaitOutcomes,
			"--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11", "--github-api-url", ghSrv.URL,
			"--scheduler-state", schedPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if gCode != int(oath.ExitReviewRequired) {
			t.Fatalf("Step 5 changed head C2 with stale C1 approval MUST exit 3 (review_required), got %d out=%s err=%s", gCode, out.String(), errBuf.String())
		}
		if depLaunches.Load() != 1 {
			t.Fatalf("Step 5 go-dep must remain unstarted for C2 while blocked; got depLaunches=%d", depLaunches.Load())
		}
	}

	// Deliver valid signed approval specifically for C2 -> reuse go-indep (0 extra launches),
	// start go-dep EXACTLY ONCE for C2 (depLaunches 1 -> 2), and admit (B1, C2) eligible (exit 0)!
	prMu.Lock()
	approvedCommit = c2
	approvedSpecDigest = c2SpecDig
	reviewEventSeq = 301
	prMu.Unlock()

	c2ApprovedOutcomes := filepath.Join(fx.extDir, "step5-c2-approved-outcomes")
	if err := os.MkdirAll(c2ApprovedOutcomes, 0o700); err != nil {
		t.Fatal(err)
	}
	code, sumIndepC2Reuse := runGroupAttest(c2, "go-indep", "./pkg_indep", filepath.Join(c2ApprovedOutcomes, "indep.dsse.json"))
	if code != int(oath.ExitSuccess) || !sumIndepC2Reuse.Reused || indepLaunches.Load() != 2 {
		t.Fatalf("Step 5 post-C2-approval must reuse go-indep with 0 extra launches: code=%d reused=%v indepLaunches=%d", code, sumIndepC2Reuse.Reused, indepLaunches.Load())
	}
	code, sumDepC2 := runGroupAttest(c2, "go-dep", "./pkg_dep", filepath.Join(c2ApprovedOutcomes, "dep.dsse.json"))
	if code != int(oath.ExitSuccess) || sumDepC2.Reused || depLaunches.Load() != 2 {
		t.Fatalf("Step 5 post-C2-approval must start go-dep EXACTLY ONCE for C2: code=%d reused=%v depLaunches=%d", code, sumDepC2.Reused, depLaunches.Load())
	}
	{
		var out, errBuf bytes.Buffer
		gCode := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c2,
			"--outcomes-dir", c2ApprovedOutcomes,
			"--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11", "--github-api-url", ghSrv.URL,
			"--scheduler-state", schedPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if gCode != int(oath.ExitSuccess) {
			t.Fatalf("Step 5 freshly approved C2 expected exit 0 (eligible), got %d out=%s err=%s", gCode, out.String(), errBuf.String())
		}
	}

	// Duplicate approval delivery for C2 -> ZERO extra launches for EITHER group (indep=2, dep=2)!
	prMu.Lock()
	reviewEventSeq = 302
	prMu.Unlock()

	c2DupOutcomes := filepath.Join(fx.extDir, "step5-c2-dup-outcomes")
	if err := os.MkdirAll(c2DupOutcomes, 0o700); err != nil {
		t.Fatal(err)
	}
	code, sumIndepC2Dup := runGroupAttest(c2, "go-indep", "./pkg_indep", filepath.Join(c2DupOutcomes, "indep.dsse.json"))
	if code != int(oath.ExitSuccess) || !sumIndepC2Dup.Reused || indepLaunches.Load() != 2 {
		t.Fatalf("Step 5 duplicate C2 approval must reuse go-indep (0 extra launches): code=%d reused=%v indepLaunches=%d", code, sumIndepC2Dup.Reused, indepLaunches.Load())
	}
	code, sumDepC2Dup := runGroupAttest(c2, "go-dep", "./pkg_dep", filepath.Join(c2DupOutcomes, "dep.dsse.json"))
	if code != int(oath.ExitSuccess) || !sumDepC2Dup.Reused || depLaunches.Load() != 2 {
		t.Fatalf("Step 5 duplicate C2 approval must reuse go-dep (0 extra launches): code=%d reused=%v depLaunches=%d", code, sumDepC2Dup.Reused, depLaunches.Load())
	}
	if totalLaunches.Load() != 4 {
		t.Fatalf("Step 5 expected total launches == 4 (C1: 1+1, C2: 1+1), got %d", totalLaunches.Load())
	}
	{
		var out, errBuf bytes.Buffer
		gCode := run([]string{
			"gate", "--mode", "B2", "--json",
			"--repo", fx.repoDir, "--base", fx.baseOID, "--candidate", c2,
			"--outcomes-dir", c2DupOutcomes,
			"--github-owner", "acme", "--github-repo", "item3", "--github-pr", "11", "--github-api-url", ghSrv.URL,
			"--scheduler-state", schedPath,
			"--binding-store", bindStorePath,
		}, nil, &out, &errBuf)
		if gCode != int(oath.ExitSuccess) {
			t.Fatalf("Step 5 duplicate C2 approval gate expected exit 0, got %d out=%s err=%s", gCode, out.String(), errBuf.String())
		}
	}
}
