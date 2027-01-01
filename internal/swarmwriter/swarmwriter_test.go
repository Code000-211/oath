package swarmwriter

import (
	"context"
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

func makeEligibleReceiptJSON(t *testing.T, targetRef, baseOID, candOID, candTree string, now time.Time) ([]byte, string) {
	t.Helper()
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "core",
		Platform:      "linux/amd64",
		Cases: []oath.InventoryCase{
			{
				ID:       "pkg::TestOne",
				Suite:    "pkg",
				Leaf:     "TestOne",
				Purpose:  "unit",
				Profile:  "core",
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
		TrustEpoch:           1,
		RequiredSigners:      []string{"verifier-1"},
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
	return canon, digest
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
	tmp := t.TempDir()
	coord, err := NewCoordinator(repo, filepath.Join(tmp, "swarm-state.json"), filepath.Join(tmp, "witness-store.json"))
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
	receiptRaw, receiptDigest := makeEligibleReceiptJSON(t, "refs/heads/main", baseOID, candOID, candTree, now)
	if _, err := coord.Finalize(ctx, FinalizeRequest{
		SwarmID:               "swarm-1",
		TargetRef:             "refs/heads/main",
		ExpectedGen:           1,
		ExpectedEpoch:         1,
		CollectID:             "wrong-collect-id",
		ReceiptRaw:            receiptRaw,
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
		ReceiptRaw:            receiptRaw,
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
	tmp := t.TempDir()
	statePath := filepath.Join(tmp, "swarm-state.json")
	witnessPath := filepath.Join(tmp, "witness-store.json")
	coord, err := NewCoordinator(repo, statePath, witnessPath)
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
	receiptRaw, receiptDigest := makeEligibleReceiptJSON(t, "refs/heads/main", baseOID, candOID, candTree, now)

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
			ReceiptRaw:            receiptRaw,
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
	coord2, err := NewCoordinator(repo2, filepath.Join(tmp2, "state.json"), filepath.Join(tmp2, "wit.json"))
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
	raw2, dig2 := makeEligibleReceiptJSON(t, "refs/heads/main", base2, cand2, tree2, now)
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
