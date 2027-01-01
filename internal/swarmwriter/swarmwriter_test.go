package swarmwriter

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func initSwarmRepo(t *testing.T) (repo string, baseOID, sliceA, sliceB, candOID, candTree string) {
	t.Helper()
	repo = t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	run("init", "-b", "main")
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("base.txt", "base\n")
	run("add", ".")
	run("commit", "-m", "base")
	baseOID = run("rev-parse", "HEAD")

	// Create two detached slice commits and a merged candidate commit (all not on main yet).
	run("checkout", "--detach", baseOID)
	write("slice-a.txt", "slice-a\n")
	run("add", ".")
	run("commit", "-m", "slice A")
	sliceA = run("rev-parse", "HEAD")

	run("checkout", "--detach", baseOID)
	write("slice-b.txt", "slice-b\n")
	run("add", ".")
	run("commit", "-m", "slice B")
	sliceB = run("rev-parse", "HEAD")

	run("checkout", "--detach", baseOID)
	write("slice-a.txt", "slice-a\n")
	write("slice-b.txt", "slice-b\n")
	run("add", ".")
	run("commit", "-m", "candidate C")
	candOID = run("rev-parse", "HEAD")
	candTree = run("rev-parse", "HEAD^{tree}")

	run("checkout", "main")
	return repo, baseOID, sliceA, sliceB, candOID, candTree
}

type testPublisher struct {
	priv   ed25519.PrivateKey
	signer oath.SignerIdentity
}

func makeTestPublisher(t *testing.T, principal, role string, revoked bool) testPublisher {
	t.Helper()
	_, priv, pubSSH, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, keyID, err := receipt.ParseOpenSSHPublicKey(pubSSH)
	if err != nil {
		t.Fatal(err)
	}
	return testPublisher{
		priv: priv,
		signer: oath.SignerIdentity{
			Principal:  principal,
			KeyID:      keyID,
			PublicKey:  pubSSH,
			Role:       role,
			Namespaces: []string{oath.SSHSIGNamespaceAdmission},
			Revoked:    revoked,
		},
	}
}

func makeEligibleReceiptEnv(t *testing.T, pub testPublisher, targetRef, baseOID, candOID, candTree string, now time.Time, expiresAt *time.Time, epoch oath.Counter, waivers []string) (*oath.DSSEEnvelope, []byte, string) {
	t.Helper()
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "core",
		Platform:      "linux/amd64",
		Cases: []oath.InventoryCase{
			{
				ID:           "pkg::TestOne",
				Suite:        "pkg",
				Leaf:         "TestOne",
				Purpose:      "unit",
				Profile:      "core",
				PlatformRule: oath.PlatformRule{RequiredPlatforms: []string{"linux/amd64"}},
				Commitment: oath.AssuranceDimensions{
					MinIsolationTier:   oath.Tier1,
					OracleIndependence: "protected_blackbox",
					EvidenceKind:       "go_test_json",
					CoverageMode:       "enumerated",
				},
			},
		},
	}
	rec := oath.AdmissionReceipt{
		SchemaVersion:        oath.SchemaVersionAdmission,
		ProjectID:            "proj-swarm",
		TargetRef:            targetRef,
		BaseCommit:           baseOID,
		CandidateCommit:      candOID,
		CandidateTree:        candTree,
		SourceManifestDigest: strings.Repeat("a", 64),
		View: oath.AuthoritativeView{
			Mode:       "git_only",
			BaseCommit: baseOID,
			ViewDigest: strings.Repeat("b", 64),
		},
		ActivePolicyDigest:   strings.Repeat("c", 64),
		ProposedPolicyDigest: strings.Repeat("c", 64),
		ExpectedSpecDigest:   strings.Repeat("d", 64),
		ActualSpecDigest:     strings.Repeat("d", 64),
		TrustEpoch:           epoch,
		RequiredSigners:      []string{pub.signer.Principal},
		AssignmentSnapshot: oath.AssignmentSnapshot{
			SnapshotID:          "snap-1",
			AuthoritativeLookup: true,
			AuthoritativeAbsent: true,
		},
		RequiredProfiles:  []string{"core"},
		RequiredVerifiers: []string{"go-test"},
		ExpectedInventory: inv,
		ObservedCases: []oath.ObservedCase{
			{
				ID:            "pkg::TestOne",
				Package:       "pkg",
				Test:          "TestOne",
				Leaf:          "TestOne",
				Purpose:       "unit",
				Status:        oath.CasePass,
				TerminalCount: 1,
				Platform:      "linux/amd64",
				Independent:   true,
			},
		},
		NextInventory:       inv,
		SealedGroupIDs:      []string{"grp-1"},
		SealedRunIDs:        []string{"run-1"},
		ImplEvidenceDigests: []string{strings.Repeat("e", 64)},
		WaiverRefs:          waivers,
		ExpiresAt:           expiresAt,
		Status:              oath.StatusEligible,
		IssuedAt:            now,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := receipt.SHA256Canonical(&rec)
	if err != nil {
		t.Fatal(err)
	}
	stmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: rec.ProjectID, Digest: map[string]string{"sha256": digest}}},
		PredicateType: oath.PredicateTypeAdmission,
		Predicate:     canon,
	}
	env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceAdmission, pub.signer.KeyID, pub.priv)
	if err != nil {
		t.Fatal(err)
	}
	return env, canon, digest
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestModeCLifecyclePauseResumeGCLateSliceIdempotencyAndPinRelease(t *testing.T) {
	ctx := context.Background()
	repo, baseOID, sliceA, sliceB, candOID, candTree := initSwarmRepo(t)
	pub := makeTestPublisher(t, "pub-alice", "publisher", false)
	tmp := t.TempDir()
	coord, err := NewCoordinatorWithConfig(CoordinatorConfig{
		RepoRoot:         repo,
		StatePath:        filepath.Join(tmp, "swarm-state.json"),
		WitnessPath:      filepath.Join(tmp, "witness-store.json"),
		AllowedSigners:   []oath.SignerIdentity{pub.signer},
		ActiveTrustEpoch: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register a retained audit record that GC must never delete.
	if err := coord.RecordRetainedAuditID("audit-retained-001"); err != nil {
		t.Fatal(err)
	}

	sw, err := coord.CreateSwarm(ctx, "swarm-1", baseOID, "owner-alice")
	if err != nil {
		t.Fatal(err)
	}
	if sw.RepoGeneration != 1 || sw.SwarmEpoch != 1 || sw.Status != SwarmActive {
		t.Fatalf("unexpected initial swarm state: %+v", sw)
	}

	// Submit two valid slices.
	if _, err := coord.SubmitSlice(ctx, "swarm-1", "peer-a", sliceA, 1, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.SubmitSlice(ctx, "swarm-1", "peer-b", sliceB, 1, 1); err != nil {
		t.Fatal(err)
	}

	// Reject stale repo_generation and stale swarm_epoch.
	if _, err := coord.SubmitSlice(ctx, "swarm-1", "peer-c", sliceA, 99, 1); err == nil {
		t.Fatalf("expected stale repo_generation rejection")
	}
	if _, err := coord.SubmitSlice(ctx, "swarm-1", "peer-c", sliceA, 1, 99); err == nil {
		t.Fatalf("expected stale swarm_epoch rejection")
	}

	// Pause preserves all pins; aggressive git gc --prune=now keeps everything reachable!
	if _, err := coord.Pause(ctx, "swarm-1", 1, 1); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repo, "gc", "--prune=now", "--quiet")

	gcRep, err := coord.ProtectFromGC(ctx, "swarm-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(gcRep.MissingPins) != 0 || len(gcRep.ReachablePins) != 3 {
		t.Fatalf("expected 3 reachable pins after pause+GC, got %+v", gcRep)
	}
	if gcRep.RetainedAuditRefs != 1 {
		t.Fatalf("expected retained audit record preserved, got %+v", gcRep)
	}

	// Resume preserves pins and allows PrepareCollect.
	if _, err := coord.Resume(ctx, "swarm-1", 1, 1); err != nil {
		t.Fatal(err)
	}
	collectID, err := coord.PrepareCollect(ctx, "swarm-1", 1, 1)
	if err != nil {
		t.Fatal(err)
	}

	// Late slice rejected cleanly once swarm is collecting/frozen.
	if _, err := coord.SubmitSlice(ctx, "swarm-1", "peer-late", sliceA, 1, 1); err == nil {
		t.Fatalf("expected late slice to be rejected while collecting")
	}

	// Pin cannot be released while collecting.
	now := time.Date(2027, 1, 1, 3, 0, 0, 0, time.UTC)
	expiry := now.Add(1 * time.Hour)
	sliceAPin := SwarmRefPrefix + "swarm-1/slices/peer-a"
	if err := coord.ReleasePin(ctx, "swarm-1", sliceAPin, "owner-alice", now.Add(2*time.Hour)); err == nil {
		t.Fatalf("expected pin release denied while collecting")
	}

	// Finalize with wrong collect_id fails.
	receiptEnv, _, receiptDigest := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, candOID, candTree, now, &expiry, 1, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID:               "swarm-1",
		TargetRef:             "refs/heads/main",
		ExpectedGen:           1,
		ExpectedEpoch:         1,
		CollectID:             "wrong-collect-id",
		ReceiptEnvelope:       receiptEnv,
		ExpectedReceiptDigest: receiptDigest,
		PinExpiresAt:          &expiry,
		Now:                   now,
	}); err == nil {
		t.Fatalf("expected finalize failure on wrong collect_id")
	}

	// Real Finalize succeeds, persists collect_id, and updates refs/heads/main B -> C.
	req := FinalizeRequest{
		SwarmID:               "swarm-1",
		TargetRef:             "refs/heads/main",
		ExpectedGen:           1,
		ExpectedEpoch:         1,
		CollectID:             collectID,
		ReceiptEnvelope:       receiptEnv,
		ExpectedReceiptDigest: receiptDigest,
		PinExpiresAt:          &expiry,
		Now:                   now,
	}
	pub1, err := coord.Finalize(ctx, req)
	if err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	if pub1.CollectID != collectID || pub1.CandidateCommit != candOID {
		t.Fatalf("unexpected published record: %+v", pub1)
	}
	if got := runGitTest(t, repo, "rev-parse", "refs/heads/main"); got != candOID {
		t.Fatalf("refs/heads/main = %s, want %s", got, candOID)
	}

	// Persisted collect_id survives lookup.
	stored, ok, err := coord.GetPublishedByCollectID(collectID)
	if err != nil || !ok || stored.CollectID != collectID {
		t.Fatalf("expected persisted collect_id %q, got ok=%v err=%v", collectID, ok, err)
	}

	// Repeated Finalize for same collect_id is strictly idempotent.
	pub2, err := coord.Finalize(ctx, req)
	if err != nil {
		t.Fatalf("idempotent Finalize failed: %v", err)
	}
	if pub2.TransitionSeq != pub1.TransitionSeq || pub2.ReceiptDigest != pub1.ReceiptDigest {
		t.Fatalf("idempotent Finalize returned different record: %+v vs %+v", pub2, pub1)
	}

	// Abort after finalize rejected.
	if _, err := coord.Abort(ctx, "swarm-1", 1, 1, "too late", nil); err == nil {
		t.Fatalf("expected abort after finalize to be rejected")
	}

	// Pin release enforces ownership AND expiry!
	if err := coord.ReleasePin(ctx, "swarm-1", sliceAPin, "mallory", now.Add(2*time.Hour)); err == nil {
		t.Fatalf("expected non-owner pin release denied")
	}
	if err := coord.ReleasePin(ctx, "swarm-1", sliceAPin, "owner-alice", now.Add(30*time.Minute)); err == nil {
		t.Fatalf("expected unexpired pin release denied")
	}
	if err := coord.ReleasePin(ctx, "swarm-1", sliceAPin, "owner-alice", expiry); err != nil {
		t.Fatalf("expected authorized expired pin release to succeed: %v", err)
	}
}

func TestAbortRacingFinalizeAndWitnessIsolationAndRecovery(t *testing.T) {
	ctx := context.Background()
	repo, baseOID, sliceA, _, candOID, candTree := initSwarmRepo(t)
	pub := makeTestPublisher(t, "pub-bob", "publisher", false)
	tmp := t.TempDir()
	statePath := filepath.Join(tmp, "swarm-state.json")
	witnessPath := filepath.Join(tmp, "witness-store.json")
	coord, err := NewCoordinatorWithConfig(CoordinatorConfig{
		RepoRoot:         repo,
		StatePath:        statePath,
		WitnessPath:      witnessPath,
		AllowedSigners:   []oath.SignerIdentity{pub.signer},
		ActiveTrustEpoch: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent witness write succeeds EVEN WHILE pubMu is held!
	coord.pubMu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- coord.RecordWitness(WitnessRecord{
			WitnessID:  "wit-1",
			CaseID:     "pkg::TestX",
			Verdict:    "fail",
			OriginTier: oath.Tier2,
			Finding: &oath.DiagnosticFinding{
				ReasonCode:     oath.ReasonRequiredCaseFailed,
				Counterexample: "bad\x1b[31m<script>alert(1)</script>input",
			},
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			coord.pubMu.Unlock()
			t.Fatalf("witness write failed while pubMu held: %v", err)
		}
	case <-time.After(500 * time.Millisecond):
		coord.pubMu.Unlock()
		t.Fatalf("witness write blocked on pubMu!")
	}
	coord.pubMu.Unlock()

	witnesses, err := coord.ListWitnesses()
	if err != nil || len(witnesses) != 1 {
		t.Fatalf("expected 1 witness, got %d err=%v", len(witnesses), err)
	}
	if strings.Contains(witnesses[0].Finding.Counterexample, "<script>") {
		t.Fatalf("expected sanitized counterexample, got %q", witnesses[0].Finding.Counterexample)
	}

	// 2. Abort racing Finalize: strictly serialized through pubMu, so at most one wins!
	if _, err := coord.CreateSwarm(ctx, "swarm-race", baseOID, "owner-bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.SubmitSlice(ctx, "swarm-race", "peer-a", sliceA, 1, 1); err != nil {
		t.Fatal(err)
	}
	collectID, err := coord.PrepareCollect(ctx, "swarm-race", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	receiptEnv, _, receiptDigest := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, candOID, candTree, now, &exp, 1, nil)

	var wg sync.WaitGroup
	var abortErr, finErr error
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, abortErr = coord.Abort(ctx, "swarm-race", 1, 1, "race-abort", nil)
	}()
	go func() {
		defer wg.Done()
		_, finErr = coord.Finalize(ctx, FinalizeRequest{
			SwarmID:               "swarm-race",
			TargetRef:             "refs/heads/main",
			ExpectedGen:           1,
			ExpectedEpoch:         1,
			CollectID:             collectID,
			ReceiptEnvelope:       receiptEnv,
			ExpectedReceiptDigest: receiptDigest,
			Now:                   now,
		})
	}()
	wg.Wait()

	if (abortErr == nil) == (finErr == nil) {
		t.Fatalf("expected exactly one winner between Abort and Finalize, got abortErr=%v finErr=%v", abortErr, finErr)
	}
	if abortErr == nil {
		sw, _, _ := coord.GetSwarm("swarm-race")
		if sw.SwarmEpoch != 2 || sw.Status != SwarmAborted {
			t.Fatalf("expected aborted swarm epoch bumped to 2, got %+v", sw)
		}
		if got := runGitTest(t, repo, "rev-parse", "refs/heads/main"); got != baseOID {
			t.Fatalf("aborted race must leave main at baseOID, got %s", got)
		}
	} else {
		if got := runGitTest(t, repo, "rev-parse", "refs/heads/main"); got != candOID {
			t.Fatalf("finalized race must land candOID on main, got %s", got)
		}
	}

	// 3. Crash recovery: simulate interrupted finalize where ref landed while derived state stayed collecting.
	repo2, base2, _, _, cand2, tree2 := initSwarmRepo(t)
	tmp2 := t.TempDir()
	coord2, err := NewCoordinatorWithConfig(CoordinatorConfig{
		RepoRoot:         repo2,
		StatePath:        filepath.Join(tmp2, "state.json"),
		WitnessPath:      filepath.Join(tmp2, "wit.json"),
		AllowedSigners:   []oath.SignerIdentity{pub.signer},
		ActiveTrustEpoch: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord2.CreateSwarm(ctx, "swarm-crash", base2, "owner-c"); err != nil {
		t.Fatal(err)
	}
	cid, err := coord2.PrepareCollect(ctx, "swarm-crash", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, raw2, dig2 := makeEligibleReceiptEnv(t, pub, "refs/heads/main", base2, cand2, tree2, now, &exp, 1, nil)
	var parsed2 oath.AdmissionReceipt
	if err := receipt.DecodeStrictJSON(raw2, &parsed2); err != nil {
		t.Fatal(err)
	}

	// Simulate durable pending_ref_update + Git ref already updated before state commit.
	coord2.pubMu.Lock()
	st, err := coord2.loadStateUnlocked()
	if err != nil {
		t.Fatal(err)
	}
	st.NextSeq++
	st.PublishedByKey[cid] = PublishedAdmissionRecord{
		TransitionSeq:   st.NextSeq,
		SwarmID:         "swarm-crash",
		TargetRef:       "refs/heads/main",
		BaseCommit:      base2,
		CandidateCommit: cand2,
		CandidateTree:   tree2,
		RepoGeneration:  1,
		SwarmEpoch:      1,
		CollectID:       cid,
		ReceiptDigest:   dig2,
		Receipt:         parsed2,
		State:           "pending_ref_update",
		PublishedAt:     now,
	}
	if err := coord2.saveStateUnlocked(st); err != nil {
		t.Fatal(err)
	}
	coord2.pubMu.Unlock()
	runGitTest(t, repo2, "update-ref", "refs/heads/main", cand2, base2)

	rep, err := coord2.RecoverDerivedState(ctx, "refs/heads/main")
	if err != nil {
		t.Fatalf("RecoverDerivedState failed: %v", err)
	}
	if len(rep.RecoveredSwarms) != 1 || rep.RecoveredSwarms[0] != "swarm-crash" {
		t.Fatalf("expected swarm-crash recovered, got %+v", rep)
	}
	swRec, _, _ := coord2.GetSwarm("swarm-crash")
	if swRec.Status != SwarmFinalized || swRec.PublishedCollectID != cid {
		t.Fatalf("expected finalized state with collect_id %q, got %+v", cid, swRec)
	}

	// Verify repo_generation bump fences stale operations cleanly.
	if _, err := coord2.CreateSwarm(ctx, "swarm-gen", base2, "owner-d"); err != nil {
		t.Fatal(err)
	}
	if _, err := coord2.BumpRepoGeneration(); err != nil {
		t.Fatal(err)
	}
	if _, err := coord2.PrepareCollect(ctx, "swarm-gen", 1, 1); err == nil {
		t.Fatalf("expected stale repo_generation rejected after bump")
	}
	var ge *oath.GateError
	_, err = coord2.PrepareCollect(ctx, "swarm-gen", 1, 1)
	if !errors.As(err, &ge) || ge.Status != oath.StatusStale {
		t.Fatalf("expected StatusStale GateError, got %v", err)
	}
}

func TestP006P007P108SecurityRegressions(t *testing.T) {
	ctx := context.Background()
	repo, baseOID, sliceA, sliceB, candOID, candTree := initSwarmRepo(t)
	pub := makeTestPublisher(t, "pub-sec", "publisher", false)
	badRole := makeTestPublisher(t, "bot-agent", "agent", false)
	revokedPub := makeTestPublisher(t, "pub-rev", "publisher", true)
	tmp := t.TempDir()

	// --- P1-08: symlink witness/state collision & lockfile collision rejected ---
	statePath := filepath.Join(tmp, "state.json")
	if err := os.WriteFile(statePath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	symWitness := filepath.Join(tmp, "witness-link.json")
	if err := os.Symlink(statePath, symWitness); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCoordinator(repo, statePath, symWitness); err == nil {
		t.Fatalf("expected symlinked witnessPath pointing to statePath to be rejected")
	}

	// Symlinked directory alias for witnessPath.
	dirA := filepath.Join(tmp, "dir-a")
	if err := os.MkdirAll(dirA, 0o700); err != nil {
		t.Fatal(err)
	}
	dirAlias := filepath.Join(tmp, "dir-alias")
	if err := os.Symlink(dirA, dirAlias); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCoordinator(repo, filepath.Join(dirA, "s.json"), filepath.Join(dirAlias, "s.json")); err == nil {
		t.Fatalf("expected symlink-aliased directory witnessPath==statePath to be rejected")
	}

	// Valid coordinator for remaining tests.
	coord, err := NewCoordinatorWithConfig(CoordinatorConfig{
		RepoRoot:         repo,
		StatePath:        filepath.Join(tmp, "real-state.json"),
		WitnessPath:      filepath.Join(tmp, "real-witness.json"),
		AllowedSigners:   []oath.SignerIdentity{pub.signer, badRole.signer, revokedPub.signer},
		ActiveTrustEpoch: 2,
	})
	if err != nil {
		t.Fatal(err)
	}

	// --- P1-08: non-commit blob/tree OID rejected in CreateSwarm and SubmitSlice ---
	blobOID := runGitTest(t, repo, "rev-parse", baseOID+":base.txt")
	treeOID := runGitTest(t, repo, "rev-parse", baseOID+"^{tree}")
	if _, err := coord.CreateSwarm(ctx, "sw-blob", blobOID, "alice"); err == nil {
		t.Fatalf("expected CreateSwarm to reject blob OID")
	}
	if _, err := coord.CreateSwarm(ctx, "sw-tree", treeOID, "alice"); err == nil {
		t.Fatalf("expected CreateSwarm to reject tree OID")
	}
	if _, err := coord.CreateSwarm(ctx, "sw-sec", baseOID, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.SubmitSlice(ctx, "sw-sec", "p-blob", blobOID, 1, 1); err == nil {
		t.Fatalf("expected SubmitSlice to reject blob OID")
	}
	if _, err := coord.SubmitSlice(ctx, "sw-sec", "p-tree", treeOID, 1, 1); err == nil {
		t.Fatalf("expected SubmitSlice to reject tree OID")
	}

	// --- P1-08: hidden witness record redacts top-level CaseID, SpecRef, non-allowlisted ErrorEnum ---
	if err := coord.RecordWitness(WitnessRecord{
		WitnessID:  "wit-hidden",
		CaseID:     "secret::HeldOutTest42",
		SpecRef:    "heldout/spec-secret.md#L99",
		ErrorEnum:  "SECRET_INTERNAL_STACKTRACE",
		Verdict:    "fail",
		OriginTier: oath.Tier3,
		Hidden:     true,
		Finding: &oath.DiagnosticFinding{
			ReasonCode:     "SECRET_LEAK",
			CaseID:         "secret::HeldOutTest42",
			Path:           "heldout/secret.go",
			Counterexample: "secret-counterexample",
		},
	}); err != nil {
		t.Fatal(err)
	}
	wits, err := coord.ListWitnesses()
	if err != nil || len(wits) != 1 {
		t.Fatalf("expected 1 witness, got %d err=%v", len(wits), err)
	}
	hw := wits[0]
	if hw.CaseID != "" || hw.SpecRef != "" {
		t.Fatalf("hidden witness leaked metadata: case_id=%q spec_ref=%q", hw.CaseID, hw.SpecRef)
	}
	if !oath.AllowlistedReasonCodes[hw.ErrorEnum] {
		t.Fatalf("hidden witness ErrorEnum %q is not allowlisted", hw.ErrorEnum)
	}

	// Oversized WitnessStore (>16 MiB) rejected.
	hugeWit := filepath.Join(tmp, "huge-witness.json")
	hf, err := os.Create(hugeWit)
	if err != nil {
		t.Fatal(err)
	}
	if err := hf.Truncate(maxWitnessStoreBytes + 1024); err != nil {
		_ = hf.Close()
		t.Fatal(err)
	}
	_ = hf.Close()
	wsHuge, err := NewWitnessStore(hugeWit)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wsHuge.List(); err == nil {
		t.Fatalf("expected WitnessStore.List to reject oversized file")
	}

	// --- P0-06: Finalize security invariants ---
	cid, err := coord.PrepareCollect(ctx, "sw-sec", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	past := now.Add(-time.Minute)

	validEnv, _, validDig := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, candOID, candTree, now, &exp, 2, []string{"waiver-once"})

	// (a) Non-refs/heads/* and invalid ref names rejected.
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/oath/forged", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: validEnv, ExpectedReceiptDigest: validDig, Now: now,
	}); err == nil {
		t.Fatalf("expected non-refs/heads targetRef rejected")
	}
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/foo..bar", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: validEnv, ExpectedReceiptDigest: validDig, Now: now,
	}); err == nil {
		t.Fatalf("expected invalid git ref name rejected")
	}

	// (b) Missing envelope, bad role signer, revoked signer rejected.
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: nil, Now: now,
	}); err == nil {
		t.Fatalf("expected nil ReceiptEnvelope rejected")
	}
	badRoleEnv, _, _ := makeEligibleReceiptEnv(t, badRole, "refs/heads/main", baseOID, candOID, candTree, now, &exp, 2, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: badRoleEnv, Now: now,
	}); err == nil {
		t.Fatalf("expected unauthorized role signer rejected")
	}
	revEnv, _, _ := makeEligibleReceiptEnv(t, revokedPub, "refs/heads/main", baseOID, candOID, candTree, now, &exp, 2, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: revEnv, Now: now,
	}); err == nil {
		t.Fatalf("expected revoked signer rejected")
	}

	// (c) Nil ExpiresAt, expired ExpiresAt, wrong TrustEpoch rejected.
	nilExpEnv, _, _ := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, candOID, candTree, now, nil, 2, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: nilExpEnv, Now: now,
	}); err == nil {
		t.Fatalf("expected nil ExpiresAt rejected")
	}
	pastEnv, _, _ := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, candOID, candTree, now, &past, 2, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: pastEnv, Now: now,
	}); err == nil {
		t.Fatalf("expected expired receipt rejected")
	}
	wrongEpochEnv, _, _ := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, candOID, candTree, now, &exp, 1, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: wrongEpochEnv, Now: now,
	}); err == nil {
		t.Fatalf("expected wrong trust_epoch rejected")
	}

	// (d) Orphan commit (0 parents) and merge commit (2 parents) rejected!
	orphanCmd := exec.Command("git", "commit-tree", candTree, "-m", "orphan")
	orphanCmd.Dir = repo
	orphanCmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	orphanRaw, err := orphanCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	orphanOID := strings.TrimSpace(string(orphanRaw))
	orphanEnv, _, _ := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, orphanOID, candTree, now, &exp, 2, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: orphanEnv, Now: now,
	}); err == nil {
		t.Fatalf("expected orphan commit (0 parents) rejected")
	}

	mergeCmd := exec.Command("git", "commit-tree", candTree, "-p", sliceA, "-p", sliceB, "-m", "merge")
	mergeCmd.Dir = repo
	mergeCmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
	mergeRaw, err := mergeCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	mergeOID := strings.TrimSpace(string(mergeRaw))
	mergeEnv, _, _ := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, mergeOID, candTree, now, &exp, 2, nil)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: mergeEnv, Now: now,
	}); err == nil {
		t.Fatalf("expected merge commit (2 parents) rejected")
	}

	// Valid Finalize consumes waiver "waiver-once" and creates write-once binding.
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-sec", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid, ReceiptEnvelope: validEnv, ExpectedReceiptDigest: validDig, Now: now,
	}); err != nil {
		t.Fatalf("expected valid Finalize to succeed: %v", err)
	}

	// (e) Write-once binding conflict: same (project, ref, B, C) with DIFFERENT receipt digest rejected!
	if _, err := coord.CreateSwarm(ctx, "sw-dup", baseOID, "alice"); err != nil {
		t.Fatal(err)
	}
	cidDup, err := coord.PrepareCollect(ctx, "sw-dup", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	exp2 := exp.Add(time.Minute)
	diffEnv, _, _ := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, candOID, candTree, now, &exp2, 2, nil)
	var dupGE *oath.GateError
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-dup", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cidDup, ReceiptEnvelope: diffEnv, Now: now,
	}); !errors.As(err, &dupGE) || dupGE.ReasonCode != oath.ReasonReceiptAlreadyBound {
		t.Fatalf("expected ReasonReceiptAlreadyBound conflict, got %v", err)
	}

	// (f) One-use waiver replay rejected on a new transition!
	if _, err := coord.CreateSwarm(ctx, "sw-waiver", baseOID, "alice"); err != nil {
		t.Fatal(err)
	}
	cidW, err := coord.PrepareCollect(ctx, "sw-waiver", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	sliceATree := runGitTest(t, repo, "rev-parse", sliceA+"^{tree}")
	replayWaiverEnv, _, _ := makeEligibleReceiptEnv(t, pub, "refs/heads/main", baseOID, sliceA, sliceATree, now, &exp, 2, []string{"waiver-once"})
	var wGE *oath.GateError
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-waiver", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cidW, ReceiptEnvelope: replayWaiverEnv, Now: now,
	}); !errors.As(err, &wGE) || wGE.ReasonCode != oath.ReasonWaiverAlreadyConsumed {
		t.Fatalf("expected ReasonWaiverAlreadyConsumed on replayed waiver, got %v", err)
	}

	// --- P0-07: Finalize retry after crash post-ref-update MUST reconcile (NEVER delete record!) ---
	repo3, base3, _, _, cand3, tree3 := initSwarmRepo(t)
	tmp3 := t.TempDir()
	coord3, err := NewCoordinatorWithConfig(CoordinatorConfig{
		RepoRoot:         repo3,
		StatePath:        filepath.Join(tmp3, "state.json"),
		WitnessPath:      filepath.Join(tmp3, "wit.json"),
		AllowedSigners:   []oath.SignerIdentity{pub.signer},
		ActiveTrustEpoch: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord3.CreateSwarm(ctx, "sw-p007", base3, "owner"); err != nil {
		t.Fatal(err)
	}
	cid3, err := coord3.PrepareCollect(ctx, "sw-p007", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	env3, raw3, dig3 := makeEligibleReceiptEnv(t, pub, "refs/heads/main", base3, cand3, tree3, now, &exp, 2, []string{"w-crash"})
	var parsed3 oath.AdmissionReceipt
	if err := receipt.DecodeStrictJSON(raw3, &parsed3); err != nil {
		t.Fatal(err)
	}
	coord3.pubMu.Lock()
	st3, err := coord3.loadStateUnlocked()
	if err != nil {
		coord3.pubMu.Unlock()
		t.Fatal(err)
	}
	st3.NextSeq++
	st3.PublishedByKey[cid3] = PublishedAdmissionRecord{
		TransitionSeq:   st3.NextSeq,
		SwarmID:         "sw-p007",
		TargetRef:       "refs/heads/main",
		BaseCommit:      base3,
		CandidateCommit: cand3,
		CandidateTree:   tree3,
		RepoGeneration:  1,
		SwarmEpoch:      1,
		CollectID:       cid3,
		ReceiptDigest:   dig3,
		Receipt:         parsed3,
		State:           "pending_ref_update",
		PublishedAt:     now,
	}
	if err := coord3.saveStateUnlocked(st3); err != nil {
		coord3.pubMu.Unlock()
		t.Fatal(err)
	}
	coord3.pubMu.Unlock()
	runGitTest(t, repo3, "update-ref", "refs/heads/main", cand3, base3)

	// Retry Finalize directly (NOT RecoverDerivedState): MUST succeed and keep record!
	reconciled, err := coord3.Finalize(ctx, FinalizeRequest{
		SwarmID: "sw-p007", TargetRef: "refs/heads/main", ExpectedGen: 1, ExpectedEpoch: 1,
		CollectID: cid3, ReceiptEnvelope: env3, ExpectedReceiptDigest: dig3, Now: now,
	})
	if err != nil {
		t.Fatalf("P0-07 Finalize retry after post-ref-update crash failed: %v", err)
	}
	if reconciled.State != "published" {
		t.Fatalf("expected reconciled state 'published', got %q", reconciled.State)
	}
	if stored, ok, err := coord3.GetPublishedByCollectID(cid3); err != nil || !ok || stored.State != "published" {
		t.Fatalf("durable collect_id record lost or unpublished: ok=%v err=%v rec=%+v", ok, err, stored)
	}
	sw3, _, _ := coord3.GetSwarm("sw-p007")
	if sw3.Status != SwarmFinalized || sw3.PublishedCollectID != cid3 {
		t.Fatalf("expected finalized swarm after retry, got %+v", sw3)
	}
}
