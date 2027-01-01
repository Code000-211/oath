package contract_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/attempt"
	"github.com/Code000-211/oath/internal/cache"
	"github.com/Code000-211/oath/internal/execution"
	"github.com/Code000-211/oath/internal/forge"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/provenance"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/internal/sandbox"
	"github.com/Code000-211/oath/internal/speculation"
	"github.com/Code000-211/oath/internal/swarmwriter"
	"github.com/Code000-211/oath/internal/tier3"
	"github.com/Code000-211/oath/pkg/oath"
)

// R34: 10 predeclared independent groups, 1 proven infra fault repeats ONLY that 1 group
// in full retaining 9 valid groups, never stitches partial attempts, never retries domain failure.
func TestR34_MultiGroupExecutorPartialRetryIsolation(t *testing.T) {
	ctx := context.Background()
	execu, err := execution.NewMultiGroupExecutor(execution.MultiGroupConfig{
		ProjectID:            testProjectID,
		MaxWorkers:           4,
		MaxTotalInfraRetries: 2,
		MaxRetriesPerGroup:   1,
	})
	if err != nil {
		t.Fatalf("NewMultiGroupExecutor: %v", err)
	}
	groups := make([]execution.IndependentGroup, 10)
	for i := 0; i < 10; i++ {
		groups[i] = execution.IndependentGroup{
			ID:                   fmt.Sprintf("g-%02d", i+1),
			Profile:              testProfile,
			Purpose:              "unit",
			EffectiveInputDigest: contractSHA256(fmt.Sprintf("in-%02d", i+1)),
		}
	}
	var mu sync.Mutex
	calls := make(map[string]int)
	rep, err := execu.Run(ctx, groups, func(_ context.Context, g execution.IndependentGroup, runID string, att int) (*oath.RunResult, error) {
		mu.Lock()
		calls[g.ID]++
		n := calls[g.ID]
		mu.Unlock()
		if g.ID == "g-04" && n == 1 {
			return &oath.RunResult{
				RunID:               runID,
				InfraFault:          true,
				InfraFaultReason:    "transient_oom_host",
				ExecutionError:      oath.SomeExecutionError("transient_oom_host"),
				DomainVerdict:       oath.VerdictUnknown,
				ObservedCases:       []oath.ObservedCase{{ID: g.ID + "::partial", Status: oath.CasePass, TerminalCount: 1}},
				StreamClosedCleanly: false,
			}, nil
		}
		return &oath.RunResult{
			RunID:               runID,
			DomainVerdict:       oath.VerdictPass,
			ExecutionError:      oath.NullExecutionError(),
			StreamClosedCleanly: true,
			ObservedCases:       []oath.ObservedCase{{ID: g.ID + "::full", Status: oath.CasePass, TerminalCount: 1}},
		}, nil
	})
	if err != nil || !rep.AllPassed {
		t.Fatalf("expected all 10 groups passed after retrying only g-04, got rep=%+v err=%v", rep, err)
	}
	if len(rep.RetainedGroups) != 9 || len(rep.RetriedGroups) != 1 || rep.RetriedGroups[0] != "g-04" {
		t.Fatalf("unexpected retained/retried sets: retained=%v retried=%v", rep.RetainedGroups, rep.RetriedGroups)
	}
	// Never stitched partial result from attempt 1.
	g4Cases := rep.Groups["g-04"].ObservedCases
	if len(g4Cases) != 1 || g4Cases[0].ID != "g-04::full" {
		t.Fatalf("partial attempt must never be stitched into final outcome: %+v", g4Cases)
	}

	// Domain failure MUST NEVER be retried (use a fresh executor so g-01 is not retained from prior Run).
	domExec, err := execution.NewMultiGroupExecutor(execution.MultiGroupConfig{
		ProjectID:            testProjectID,
		MaxWorkers:           2,
		MaxTotalInfraRetries: 2,
		MaxRetriesPerGroup:   1,
	})
	if err != nil {
		t.Fatalf("NewMultiGroupExecutor dom: %v", err)
	}
	var domCalls atomic.Int32
	domRep, err := domExec.Run(ctx, []execution.IndependentGroup{groups[0]}, func(_ context.Context, g execution.IndependentGroup, runID string, att int) (*oath.RunResult, error) {
		domCalls.Add(1)
		return &oath.RunResult{
			RunID:               runID,
			DomainVerdict:       oath.VerdictFail,
			ExecutionError:      oath.NullExecutionError(),
			StreamClosedCleanly: true,
			ObservedCases:       []oath.ObservedCase{{ID: "dom_fail", Status: oath.CaseFail, TerminalCount: 1}},
		}, nil
	})
	if err != nil || domRep.AllPassed || domCalls.Load() != 1 {
		t.Fatalf("domain failure must never retry (calls=%d): rep=%+v err=%v", domCalls.Load(), domRep, err)
	}

	RecordScenario(t, "R34", "10 independent groups with 1 infra fault retries only that group in full retaining 9 valid groups, never stitches partial results, and never retries domain failure")
}

// R35: Uncertain independence widens to recheck both groups; proven independent unchanged group reused.
func TestR35_SelectiveReuseWidening(t *testing.T) {
	dec := execution.NewSelectiveReuseDecider()
	pol := defaultPolicy(t, policy.NewEngine())
	pol.AllowSelectiveReuse = true
	in := execution.SelectiveReuseInput{
		Policy: pol,
		OldDeps: execution.DependencyGraph{
			"subj-a": {"dep-a"},
			"subj-b": {"dep-b"},
			"subj-c": {"dep-c"},
		},
		NewDeps: execution.DependencyGraph{
			"subj-a": {"dep-a"},
			"subj-b": {"dep-b"},
			"subj-c": {"dep-c"},
		},
		ChangedSubjects: []string{"subj-a"},
		Groups: []execution.ReuseGroup{
			{ID: "G_A", Subjects: []string{"subj-a"}, DirectDeps: []string{"dep-a"}},
			{ID: "G_B", Subjects: []string{"subj-b"}, DirectDeps: []string{"dep-b"}}, // uncertain independence from G_A
			{ID: "G_C", Subjects: []string{"subj-c"}, DirectDeps: []string{"dep-c"}}, // proven independent from G_A and G_B
		},
		ProvenIndependentPairs: []execution.IndependentPair{
			{GroupA: "G_A", GroupB: "G_C", ProofDigest: contractSHA256("proof-ac")},
			{GroupA: "G_B", GroupB: "G_C", ProofDigest: contractSHA256("proof-bc")},
			// Note: G_A <-> G_B intentionally omitted (uncertain!)
		},
	}
	plan, err := dec.Decide(in)
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}
	if !plan.Decisions["G_A"].MustRecheck || !plan.Decisions["G_B"].MustRecheck {
		t.Fatalf("uncertain independence must widen recheck to both G_A and G_B: %+v", plan.Decisions)
	}
	if !plan.Decisions["G_C"].CanReuse || plan.Decisions["G_C"].MustRecheck {
		t.Fatalf("proven independent unchanged group G_C should be reused: %+v", plan.Decisions["G_C"])
	}

	RecordScenario(t, "R35", "uncertain independence widens recheck to both groups while proven independent unchanged group is reused")
}

// R61: Real Git checkpoint via private GIT_INDEX_FILE, deletes, symlinks, unusual paths,
// concurrent edit detection, lock contention fallback, and derived index deletion + clean rebuild.
func TestR61_AttemptCheckpointsAndDerivedIndexRebuild(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	initGitRepo(t, repo)
	baseOID := commitFiles(t, repo, "base", map[string]string{
		"keep.txt":   "keep\n",
		"delete.txt": "remove me\n",
	})

	idxPath := filepath.Join(t.TempDir(), "derived_index.json")
	idx, err := attempt.NewDerivedIndex(idxPath, 200*time.Millisecond)
	if err != nil {
		t.Fatalf("NewDerivedIndex: %v", err)
	}
	mgr, err := attempt.NewCheckpointManager(repo, idx)
	if err != nil {
		t.Fatalf("NewCheckpointManager: %v", err)
	}

	// Record .git/index bytes before capture to assert byte-for-byte immutability.
	indexPath := filepath.Join(repo, ".git", "index")
	indexBefore, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read .git/index before capture: %v", err)
	}

	// Deletes, symlinks, and unusual paths (spaces, quotes).
	if err := os.Remove(filepath.Join(repo, "delete.txt")); err != nil {
		t.Fatalf("remove delete.txt: %v", err)
	}
	if err := os.Symlink("keep.txt", filepath.Join(repo, "link_to_keep")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	unusual := "dir with spaces/file'quote.txt"
	writeFile(t, repo, unusual, []byte("unusual content\n"))

	rec, err := mgr.Capture(ctx, "ws-1", baseOID, attempt.DefaultCaptureOptions())
	if err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if rec.CommitOID == "" {
		t.Fatal("expected captured checkpoint commit OID")
	}

	// Verify .git/index is byte-for-byte immutable after capture.
	indexAfter, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("read .git/index after capture: %v", err)
	}
	if !bytes.Equal(indexBefore, indexAfter) {
		t.Fatalf(".git/index mutated during Capture: before=%d bytes after=%d bytes", len(indexBefore), len(indexAfter))
	}

	// Verify exact captured checkpoint tree: delete.txt absent, link_to_keep symlink target bytes hashed.
	lsTree := runGit(t, repo, "ls-tree", "-r", rec.CommitOID)
	if strings.Contains(lsTree, "\tdelete.txt") {
		t.Fatalf("deleted file delete.txt must NOT exist in checkpoint tree:\n%s", lsTree)
	}
	if !strings.Contains(lsTree, "120000 blob ") || !strings.Contains(lsTree, "\tlink_to_keep") {
		t.Fatalf("symlink link_to_keep missing or wrong mode in checkpoint tree:\n%s", lsTree)
	}
	if !strings.Contains(lsTree, unusual) && !strings.Contains(lsTree, "file'quote.txt") {
		t.Fatalf("unusual path missing from checkpoint tree:\n%s", lsTree)
	}
	wantSymSum := sha256.Sum256([]byte("keep.txt"))
	wantSymHex := hex.EncodeToString(wantSymSum[:])
	foundSymEntry := false
	for _, ent := range rec.Entries {
		if ent.Path == "link_to_keep" {
			foundSymEntry = true
			if ent.Kind != "symlink" || ent.ContentSHA256 != wantSymHex {
				t.Fatalf("expected symlink target bytes hashed for link_to_keep (want sha256=%s), got %+v", wantSymHex, ent)
			}
		}
	}
	if !foundSymEntry {
		t.Fatalf("link_to_keep entry missing from CheckpointRecord.Entries: %+v", rec.Entries)
	}

	// Delete derived index DB completely and rebuild cleanly from Git refs without losing evidence.
	if err := os.Remove(idxPath); err != nil {
		t.Fatalf("remove derived index: %v", err)
	}
	rebuilt, err := mgr.RebuildIndex(ctx)
	if err != nil || rebuilt < 1 {
		t.Fatalf("RebuildIndex after loss failed: count=%d err=%v", rebuilt, err)
	}
	refsList, err := mgr.ListFromRefs(ctx, "ws-1")
	if err != nil || len(refsList) != 1 || refsList[0].CommitOID != rec.CommitOID {
		t.Fatalf("expected checkpoint preserved in Git refs: %+v err=%v", refsList, err)
	}

	// Verify RunWithIndexClosed releases index during verifier execution.
	closedInside := false
	if err := mgr.RunWithIndexClosed(ctx, func() error {
		closedInside = idx.IsClosed()
		return nil
	}); err != nil || !closedInside {
		t.Fatalf("expected index closed during callback: closed=%v err=%v", closedInside, err)
	}

	// Flock lock-contention fallback: holding exclusive flock on index lockfile must NOT block Capture.
	contendIdxPath := filepath.Join(t.TempDir(), "contended.json")
	contendIdx, err := attempt.NewDerivedIndex(contendIdxPath, 30*time.Millisecond)
	if err != nil {
		t.Fatalf("NewDerivedIndex contend: %v", err)
	}
	contendMgr, err := attempt.NewCheckpointManager(repo, contendIdx)
	if err != nil {
		t.Fatalf("NewCheckpointManager contend: %v", err)
	}
	lockFile, err := os.OpenFile(contendIdx.LockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open lockfile: %v", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockFile.Close()
		t.Fatalf("flock lockfile: %v", err)
	}
	contendStart := time.Now()
	contendRec, err := contendMgr.Capture(ctx, "ws-contend", baseOID, attempt.DefaultCaptureOptions())
	contendElapsed := time.Since(contendStart)
	if err != nil {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		t.Fatalf("Capture should succeed despite index flock contention, got %v", err)
	}
	if !contendRec.IndexContended || contendElapsed > time.Second {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		t.Fatalf("expected IndexContended=true with bounded fallback (elapsed=%v), got %+v", contendElapsed, contendRec)
	}
	if _, hit, err := contendIdx.Get(contendRec.CommitOID); err != nil || hit {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		t.Fatalf("expected clean cache miss under flock contention, got hit=%v err=%v", hit, err)
	}
	_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	_ = lockFile.Close()

	// Concurrent-edit detection: mutate working tree files concurrently during Capture until ErrConcurrentEdit triggers.
	churnDir := filepath.Join(repo, "churn")
	if err := os.MkdirAll(churnDir, 0o755); err != nil {
		t.Fatalf("mkdir churn: %v", err)
	}
	for i := 0; i < 64; i++ {
		if err := os.WriteFile(filepath.Join(churnDir, fmt.Sprintf("f_%02d.txt", i)), []byte("init\n"), 0o644); err != nil {
			t.Fatalf("write churn file: %v", err)
		}
	}
	stopChurn := make(chan struct{})
	var churnWG sync.WaitGroup
	churnWG.Add(1)
	go func() {
		defer churnWG.Done()
		iter := 0
		for {
			select {
			case <-stopChurn:
				return
			default:
				p := filepath.Join(churnDir, fmt.Sprintf("f_%02d.txt", iter%64))
				_ = os.WriteFile(p, []byte(fmt.Sprintf("mut-%d\n", iter)), 0o644)
				iter++
			}
		}
	}()
	detectedConcurrent := false
	for i := 0; i < 200; i++ {
		cRec, cErr := mgr.Capture(ctx, "ws-race", baseOID, attempt.DefaultCaptureOptions())
		if errors.Is(cErr, attempt.ErrConcurrentEdit) {
			if cRec == nil || !cRec.Provisional || !cRec.ConcurrentEdit {
				close(stopChurn)
				churnWG.Wait()
				t.Fatalf("expected provisional concurrent edit record, got %+v", cRec)
			}
			detectedConcurrent = true
			break
		}
	}
	close(stopChurn)
	churnWG.Wait()
	if !detectedConcurrent {
		t.Fatal("expected concurrent-edit detection (attempt.ErrConcurrentEdit) during concurrent working-tree mutation")
	}

	RecordScenario(t, "R61", "private GIT_INDEX_FILE checkpoint preserved .git/index byte-for-byte, verified delete.txt absent and symlink target bytes hashed, handled unusual paths, detected concurrent edits, fell back under flock contention, closed index during run, and rebuilt derived index cleanly from Git refs")
}

// R63: Real Git Mode C coordinated publication: two slices, pause/resume, git gc --prune=now
// pin reachability, late slice rejected, abort racing finalize serialized, collect_id persisted
// & crash-recovered, pin release ownership/state/expiry check, isolated witness writes.
func TestR63_SwarmWriterModeCCoordinatedPublication(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	initGitRepo(t, repo)
	baseOID := commitFiles(t, repo, "base", map[string]string{"a.txt": "base\n"})

	runGit(t, repo, "checkout", "-b", "slice-a", baseOID)
	sliceA := commitFiles(t, repo, "slice A", map[string]string{"slice_a.txt": "a\n"})
	runGit(t, repo, "checkout", "-b", "slice-b", baseOID)
	sliceB := commitFiles(t, repo, "slice B", map[string]string{"slice_b.txt": "b\n"})
	// Unrelated orphan commit (not sole parent baseOID) for negative P0 test.
	runGit(t, repo, "checkout", "--orphan", "orphan-br")
	runGit(t, repo, "rm", "-rf", ".")
	orphanOID := commitFiles(t, repo, "orphan", map[string]string{"orphan.txt": "x\n"})
	orphanTree := runGit(t, repo, "rev-parse", orphanOID+"^{tree}")
	runGit(t, repo, "checkout", "main")

	_, pubPriv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair publisher: %v", err)
	}
	_, pubKeyID, err := receipt.ParseOpenSSHPublicKey(pubLine)
	if err != nil {
		t.Fatalf("ParseOpenSSHPublicKey publisher: %v", err)
	}
	pubSigner := oath.SignerIdentity{
		Principal: "pub-alice", Role: "publisher", PublicKey: pubLine, KeyID: pubKeyID,
		Namespaces: []string{oath.SSHSIGNamespaceAdmission},
	}

	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	witnessPath := filepath.Join(dir, "witness.json")
	coord, err := swarmwriter.NewCoordinatorWithConfig(swarmwriter.CoordinatorConfig{
		RepoRoot:         repo,
		StatePath:        statePath,
		WitnessPath:      witnessPath,
		AllowedSigners:   []oath.SignerIdentity{pubSigner},
		ActiveTrustEpoch: 1,
	})
	if err != nil {
		t.Fatalf("NewCoordinatorWithConfig: %v", err)
	}
	sw, err := coord.CreateSwarm(ctx, "sw-1", baseOID, "owner-1")
	if err != nil {
		t.Fatalf("CreateSwarm: %v", err)
	}
	if _, err := coord.SubmitSlice(ctx, sw.SwarmID, "peer-a", sliceA, sw.RepoGeneration, sw.SwarmEpoch); err != nil {
		t.Fatalf("SubmitSlice A: %v", err)
	}
	if _, err := coord.SubmitSlice(ctx, sw.SwarmID, "peer-b", sliceB, sw.RepoGeneration, sw.SwarmEpoch); err != nil {
		t.Fatalf("SubmitSlice B: %v", err)
	}

	// Pause & resume while protecting pins from aggressive GC.
	paused, err := coord.Pause(ctx, sw.SwarmID, sw.RepoGeneration, sw.SwarmEpoch)
	if err != nil || paused.Status != swarmwriter.SwarmPaused {
		t.Fatalf("Pause failed: %+v err=%v", paused, err)
	}
	gcRep, err := coord.ProtectFromGC(ctx, sw.SwarmID)
	if err != nil || len(gcRep.MissingPins) > 0 || len(gcRep.ReachablePins) == 0 {
		t.Fatalf("ProtectFromGC failed: %+v err=%v", gcRep, err)
	}
	runGit(t, repo, "gc", "--prune=now")
	resumed, err := coord.Resume(ctx, sw.SwarmID, paused.RepoGeneration, paused.SwarmEpoch)
	if err != nil || resumed.Status != swarmwriter.SwarmActive {
		t.Fatalf("Resume failed: %+v err=%v", resumed, err)
	}

	// ReleasePin MUST fail while swarm is non-terminal (active).
	now := time.Now().UTC()
	exp := now.Add(time.Hour)
	var samplePinRef string
	for refName := range resumed.Pins {
		samplePinRef = refName
		break
	}
	if err := coord.ReleasePin(ctx, sw.SwarmID, samplePinRef, "owner-1", exp.Add(time.Minute)); err == nil {
		t.Fatal("ReleasePin must fail while swarm is in non-terminal state")
	}

	// Isolated lock-free witness writes succeed even while state.json.lock (pubMu/state lock) is held!
	stateLock, err := os.OpenFile(statePath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open state lock: %v", err)
	}
	if err := syscall.Flock(int(stateLock.Fd()), syscall.LOCK_EX); err != nil {
		_ = stateLock.Close()
		t.Fatalf("flock state lock: %v", err)
	}
	wsDirect, err := swarmwriter.NewWitnessStore(witnessPath)
	if err != nil {
		_ = syscall.Flock(int(stateLock.Fd()), syscall.LOCK_UN)
		_ = stateLock.Close()
		t.Fatalf("NewWitnessStore: %v", err)
	}
	witDone := make(chan error, 1)
	go func() {
		witDone <- wsDirect.Append(swarmwriter.WitnessRecord{
			WitnessID: "wit-1", CaseID: "T1", Verdict: "fail", OriginTier: oath.Tier2, RecordedAt: now,
		})
	}()
	select {
	case wErr := <-witDone:
		if wErr != nil {
			_ = syscall.Flock(int(stateLock.Fd()), syscall.LOCK_UN)
			_ = stateLock.Close()
			t.Fatalf("concurrent lock-free WitnessStore.Append failed: %v", wErr)
		}
	case <-time.After(500 * time.Millisecond):
		_ = syscall.Flock(int(stateLock.Fd()), syscall.LOCK_UN)
		_ = stateLock.Close()
		t.Fatal("WitnessStore.Append blocked while state lock was held!")
	}
	_ = syscall.Flock(int(stateLock.Fd()), syscall.LOCK_UN)
	_ = stateLock.Close()
	if wits, err := coord.ListWitnesses(); err != nil || len(wits) != 1 {
		t.Fatalf("expected 1 isolated witness record, got %+v err=%v", wits, err)
	}

	// PrepareCollect freezes swarm; late slice MUST be rejected.
	collectID, err := coord.PrepareCollect(ctx, sw.SwarmID, resumed.RepoGeneration, resumed.SwarmEpoch)
	if err != nil || collectID == "" {
		t.Fatalf("PrepareCollect failed: id=%q err=%v", collectID, err)
	}
	if _, err := coord.SubmitSlice(ctx, sw.SwarmID, "peer-late", sliceB, resumed.RepoGeneration, resumed.SwarmEpoch); err == nil {
		t.Fatal("late slice after PrepareCollect MUST be rejected")
	}

	makeSignedAdm := func(candOID, candTree string, expiresAt *time.Time) (*oath.DSSEEnvelope, string) {
		inv := oath.Inventory{
			SchemaVersion: "oath.inventory/v1", Profile: testProfile, Platform: testPlatform,
			Cases: []oath.InventoryCase{{
				ID: "pkg::TestOne", Suite: "pkg", Leaf: "TestOne", Purpose: "unit", Profile: testProfile,
				PlatformRule: oath.PlatformRule{RequiredPlatforms: []string{testPlatform}},
				Commitment:   oath.AssuranceDimensions{MinIsolationTier: oath.Tier1, OracleIndependence: "protected_blackbox", EvidenceKind: "go_test_json", CoverageMode: "enumerated"},
			}},
		}
		admRec := oath.AdmissionReceipt{
			SchemaVersion: oath.SchemaVersionAdmission, ProjectID: testProjectID, TargetRef: testTargetRef,
			BaseCommit: baseOID, CandidateCommit: candOID, CandidateTree: candTree,
			SourceManifestDigest: contractSHA256("manifest"),
			View:                 oath.AuthoritativeView{Mode: "git_only", BaseCommit: baseOID, ViewDigest: contractSHA256("view")},
			ActivePolicyDigest:   contractSHA256("pol"), ProposedPolicyDigest: contractSHA256("pol"),
			ExpectedSpecDigest:   contractSHA256("spec"), ActualSpecDigest: contractSHA256("spec"),
			TrustEpoch: 1, RequiredSigners: []string{"verifier-1"},
			AssignmentSnapshot: oath.AssignmentSnapshot{SnapshotID: "snap-1", AuthoritativeLookup: true, AuthoritativeAbsent: true},
			RequiredProfiles:   []string{testProfile}, RequiredVerifiers: []string{testVerifier},
			ExpectedInventory: inv, NextInventory: inv,
			ObservedCases:       []oath.ObservedCase{{ID: "pkg::TestOne", Package: "pkg", Test: "TestOne", Leaf: "TestOne", Purpose: "unit", Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true}},
			SealedGroupIDs:      []string{"grp-1"}, SealedRunIDs: []string{"run-1"},
			ImplEvidenceDigests: []string{contractSHA256("ev-1")},
			Status:              oath.StatusEligible, IssuedAt: now, ExpiresAt: expiresAt,
		}
		rawAdm, err := json.Marshal(admRec)
		if err != nil {
			t.Fatalf("marshal AdmissionReceipt: %v", err)
		}
		canon, err := receipt.CanonicalizeJSON(rawAdm)
		if err != nil {
			t.Fatalf("canonicalize AdmissionReceipt: %v", err)
		}
		env, err := receipt.SignStatement(&oath.InTotoStatement{
			Type:          oath.InTotoStatementTypeV1,
			Subject:       []oath.InTotoSubject{{Name: testTargetRef, Digest: map[string]string{"sha256": contractSHA256(string(canon))}}},
			PredicateType: oath.PredicateTypeAdmission,
			Predicate:     canon,
		}, oath.SSHSIGNamespaceAdmission, pubKeyID, pubPriv)
		if err != nil {
			t.Fatalf("SignStatement admission: %v", err)
		}
		return env, contractSHA256(string(canon))
	}

	candTree := runGit(t, repo, "rev-parse", sliceA+"^{tree}")
	validEnv, validDigest := makeSignedAdm(sliceA, candTree, &exp)

	// Negative fencing checks: wrong repo_generation, wrong swarm_epoch, wrong collect_id.
	if _, err := coord.Finalize(ctx, swarmwriter.FinalizeRequest{
		SwarmID: sw.SwarmID, TargetRef: testTargetRef, ExpectedGen: resumed.RepoGeneration + 1, ExpectedEpoch: resumed.SwarmEpoch,
		CollectID: collectID, ReceiptEnvelope: validEnv, ExpectedReceiptDigest: validDigest, PinExpiresAt: &exp, Now: now,
	}); err == nil {
		t.Fatal("wrong repo_generation MUST fail Finalize fencing")
	}
	if _, err := coord.Finalize(ctx, swarmwriter.FinalizeRequest{
		SwarmID: sw.SwarmID, TargetRef: testTargetRef, ExpectedGen: resumed.RepoGeneration, ExpectedEpoch: resumed.SwarmEpoch + 1,
		CollectID: collectID, ReceiptEnvelope: validEnv, ExpectedReceiptDigest: validDigest, PinExpiresAt: &exp, Now: now,
	}); err == nil {
		t.Fatal("wrong swarm_epoch MUST fail Finalize fencing")
	}
	if _, err := coord.Finalize(ctx, swarmwriter.FinalizeRequest{
		SwarmID: sw.SwarmID, TargetRef: testTargetRef, ExpectedGen: resumed.RepoGeneration, ExpectedEpoch: resumed.SwarmEpoch,
		CollectID: "wrong-collect-id", ReceiptEnvelope: validEnv, ExpectedReceiptDigest: validDigest, PinExpiresAt: &exp, Now: now,
	}); err == nil {
		t.Fatal("wrong collect_id MUST fail Finalize fencing")
	}

	// Negative receipt checks: expired receipt and orphan commit (not sole parent B).
	past := now.Add(-time.Minute)
	expEnv, expDigest := makeSignedAdm(sliceA, candTree, &past)
	if _, err := coord.Finalize(ctx, swarmwriter.FinalizeRequest{
		SwarmID: sw.SwarmID, TargetRef: testTargetRef, ExpectedGen: resumed.RepoGeneration, ExpectedEpoch: resumed.SwarmEpoch,
		CollectID: collectID, ReceiptEnvelope: expEnv, ExpectedReceiptDigest: expDigest, PinExpiresAt: &exp, Now: now,
	}); err == nil {
		t.Fatal("expired AdmissionReceipt MUST be rejected by Finalize")
	}
	orphEnv, orphDigest := makeSignedAdm(orphanOID, orphanTree, &exp)
	if _, err := coord.Finalize(ctx, swarmwriter.FinalizeRequest{
		SwarmID: sw.SwarmID, TargetRef: testTargetRef, ExpectedGen: resumed.RepoGeneration, ExpectedEpoch: resumed.SwarmEpoch,
		CollectID: collectID, ReceiptEnvelope: orphEnv, ExpectedReceiptDigest: orphDigest, PinExpiresAt: &exp, Now: now,
	}); err == nil {
		t.Fatal("orphan commit (not sole parent B) MUST be rejected by Finalize")
	}

	// True concurrent Abort vs Finalize race with start barrier: exactly one wins without corruption!
	startGate := make(chan struct{})
	var raceWG sync.WaitGroup
	var abortErr, finErr error
	var pubRec *swarmwriter.PublishedAdmissionRecord
	raceWG.Add(2)
	go func() {
		defer raceWG.Done()
		<-startGate
		_, abortErr = coord.Abort(ctx, sw.SwarmID, resumed.RepoGeneration, resumed.SwarmEpoch, "race-abort", &exp)
	}()
	go func() {
		defer raceWG.Done()
		<-startGate
		pubRec, finErr = coord.Finalize(ctx, swarmwriter.FinalizeRequest{
			SwarmID:               sw.SwarmID,
			TargetRef:             testTargetRef,
			ExpectedGen:           resumed.RepoGeneration,
			ExpectedEpoch:         resumed.SwarmEpoch,
			CollectID:             collectID,
			ReceiptEnvelope:       validEnv,
			ExpectedReceiptDigest: validDigest,
			PinExpiresAt:          &exp,
			Now:                   now,
		})
	}()
	close(startGate)
	raceWG.Wait()

	if (abortErr == nil) == (finErr == nil) {
		t.Fatalf("expected exactly one winner between concurrent Abort and Finalize, got abortErr=%v finErr=%v", abortErr, finErr)
	}
	if finErr == nil {
		if pubRec == nil || pubRec.CollectID != collectID {
			t.Fatalf("expected finalized record with collectID=%q, got %+v", collectID, pubRec)
		}
		if live := runGit(t, repo, "rev-parse", testTargetRef); live != sliceA {
			t.Fatalf("finalized race must land sliceA on main, got %s", live)
		}
	} else {
		if live := runGit(t, repo, "rev-parse", testTargetRef); live != baseOID {
			t.Fatalf("aborted race must leave main at baseOID, got %s", live)
		}
	}

	// Pin release checks: wrong owner rejected, before expiry rejected, valid owner after expiry succeeds!
	if err := coord.ReleasePin(ctx, sw.SwarmID, samplePinRef, "attacker", exp.Add(time.Minute)); err == nil {
		t.Fatal("wrong owner must not release swarm pin")
	}
	if err := coord.ReleasePin(ctx, sw.SwarmID, samplePinRef, "owner-1", now); err == nil {
		t.Fatal("owner must not release swarm pin before PinExpiresAt")
	}
	if err := coord.ReleasePin(ctx, sw.SwarmID, samplePinRef, "owner-1", exp.Add(time.Minute)); err != nil {
		t.Fatalf("owner should release pin after terminal state and expiry, got %v", err)
	}

	// Real crash recovery via coord.RecoverDerivedState on pending_ref_update after ref already landed!
	crashStatePath := filepath.Join(dir, "crash_state.json")
	crashWitnessPath := filepath.Join(dir, "crash_witness.json")
	crashRepo := t.TempDir()
	initGitRepo(t, crashRepo)
	cBase := commitFiles(t, crashRepo, "base", map[string]string{"x.txt": "0\n"})
	runGit(t, crashRepo, "checkout", "-b", "crash-slice", cBase)
	cCand := commitFiles(t, crashRepo, "cand", map[string]string{"x.txt": "1\n"})
	cTree := runGit(t, crashRepo, "rev-parse", cCand+"^{tree}")
	runGit(t, crashRepo, "checkout", "main")
	crashCoord, err := swarmwriter.NewCoordinatorWithConfig(swarmwriter.CoordinatorConfig{
		RepoRoot: crashRepo, StatePath: crashStatePath, WitnessPath: crashWitnessPath,
		AllowedSigners: []oath.SignerIdentity{pubSigner}, ActiveTrustEpoch: 1,
	})
	if err != nil {
		t.Fatalf("NewCoordinatorWithConfig crash: %v", err)
	}
	cSw, err := crashCoord.CreateSwarm(ctx, "sw-crash", cBase, "owner-1")
	if err != nil {
		t.Fatalf("CreateSwarm crash: %v", err)
	}
	if _, err := crashCoord.SubmitSlice(ctx, cSw.SwarmID, "peer-a", cCand, cSw.RepoGeneration, cSw.SwarmEpoch); err != nil {
		t.Fatalf("SubmitSlice crash: %v", err)
	}
	cCollect, err := crashCoord.PrepareCollect(ctx, cSw.SwarmID, cSw.RepoGeneration, cSw.SwarmEpoch)
	if err != nil {
		t.Fatalf("PrepareCollect crash: %v", err)
	}
	// Build a signed receipt matching cBase -> cCand.
	cInv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1", Profile: testProfile, Platform: testPlatform,
		Cases: []oath.InventoryCase{{
			ID: "pkg::TestOne", Suite: "pkg", Leaf: "TestOne", Purpose: "unit", Profile: testProfile,
			PlatformRule: oath.PlatformRule{RequiredPlatforms: []string{testPlatform}},
			Commitment:   oath.AssuranceDimensions{MinIsolationTier: oath.Tier1, OracleIndependence: "protected_blackbox", EvidenceKind: "go_test_json", CoverageMode: "enumerated"},
		}},
	}
	cAdm := oath.AdmissionReceipt{
		SchemaVersion: oath.SchemaVersionAdmission, ProjectID: testProjectID, TargetRef: testTargetRef,
		BaseCommit: cBase, CandidateCommit: cCand, CandidateTree: cTree,
		SourceManifestDigest: contractSHA256("manifest"),
		View:                 oath.AuthoritativeView{Mode: "git_only", BaseCommit: cBase, ViewDigest: contractSHA256("view")},
		ActivePolicyDigest:   contractSHA256("pol"), ProposedPolicyDigest: contractSHA256("pol"),
		ExpectedSpecDigest:   contractSHA256("spec"), ActualSpecDigest: contractSHA256("spec"),
		TrustEpoch: 1, RequiredSigners: []string{"verifier-1"},
		AssignmentSnapshot: oath.AssignmentSnapshot{SnapshotID: "snap-1", AuthoritativeLookup: true, AuthoritativeAbsent: true},
		RequiredProfiles:   []string{testProfile}, RequiredVerifiers: []string{testVerifier},
		ExpectedInventory: cInv, NextInventory: cInv,
		ObservedCases:       []oath.ObservedCase{{ID: "pkg::TestOne", Package: "pkg", Test: "TestOne", Leaf: "TestOne", Purpose: "unit", Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true}},
		SealedGroupIDs:      []string{"grp-1"}, SealedRunIDs: []string{"run-1"},
		ImplEvidenceDigests: []string{contractSHA256("ev-1")},
		Status:              oath.StatusEligible, IssuedAt: now, ExpiresAt: &exp,
	}
	cAdmRaw, _ := json.Marshal(cAdm)
	cAdmCanon, _ := receipt.CanonicalizeJSON(cAdmRaw)
	cEnv, err := receipt.SignStatement(&oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{{Name: testTargetRef, Digest: map[string]string{"sha256": contractSHA256(string(cAdmCanon))}}},
		PredicateType: oath.PredicateTypeAdmission, Predicate: cAdmCanon,
	}, oath.SSHSIGNamespaceAdmission, pubKeyID, pubPriv)
	if err != nil {
		t.Fatalf("SignStatement crash: %v", err)
	}
	// First Finalize cleanly, then simulate crash leaving state="pending_ref_update" & swarm="collecting" AFTER ref already landed!
	if _, err := crashCoord.Finalize(ctx, swarmwriter.FinalizeRequest{
		SwarmID: cSw.SwarmID, TargetRef: testTargetRef, ExpectedGen: cSw.RepoGeneration, ExpectedEpoch: cSw.SwarmEpoch,
		CollectID: cCollect, ReceiptEnvelope: cEnv, ExpectedReceiptDigest: contractSHA256(string(cAdmCanon)), PinExpiresAt: &exp, Now: now,
	}); err != nil {
		t.Fatalf("crashCoord.Finalize: %v", err)
	}
	var rawState map[string]any
	stBytes, err := os.ReadFile(crashStatePath)
	if err != nil {
		t.Fatalf("read crash state: %v", err)
	}
	if err := json.Unmarshal(stBytes, &rawState); err != nil {
		t.Fatalf("unmarshal crash state: %v", err)
	}
	rawSwarms := rawState["swarms"].(map[string]any)
	rawSw := rawSwarms[cSw.SwarmID].(map[string]any)
	rawSw["status"] = string(swarmwriter.SwarmCollecting)
	rawSw["active_collect_id"] = cCollect
	rawPubs := rawState["published_by_collect_id"].(map[string]any)
	rawPub := rawPubs[cCollect].(map[string]any)
	rawPub["state"] = "pending_ref_update"
	tamperedState, _ := json.Marshal(rawState)
	if err := os.WriteFile(crashStatePath, tamperedState, 0o600); err != nil {
		t.Fatalf("write simulated crash state: %v", err)
	}
	// Retry Finalize on pending_ref_update after ref already landed -> idempotent success!
	replayedPub, err := crashCoord.Finalize(ctx, swarmwriter.FinalizeRequest{
		SwarmID: cSw.SwarmID, TargetRef: testTargetRef, ExpectedGen: cSw.RepoGeneration, ExpectedEpoch: cSw.SwarmEpoch,
		CollectID: cCollect, ReceiptEnvelope: cEnv, ExpectedReceiptDigest: contractSHA256(string(cAdmCanon)), PinExpiresAt: &exp, Now: now,
	})
	if err != nil || replayedPub.State != "published" {
		t.Fatalf("expected idempotent Finalize recovery on pending_ref_update, got %+v err=%v", replayedPub, err)
	}
	// Reset to pending_ref_update again and verify RecoverDerivedState reconciles derived state!
	rawPub["state"] = "pending_ref_update"
	rawSw["status"] = string(swarmwriter.SwarmCollecting)
	tamperedState, _ = json.Marshal(rawState)
	if err := os.WriteFile(crashStatePath, tamperedState, 0o600); err != nil {
		t.Fatalf("write simulated crash state 2: %v", err)
	}
	recRep, err := crashCoord.RecoverDerivedState(ctx, testTargetRef)
	if err != nil || recRep.VerifiedRecords != 1 || len(recRep.RecoveredSwarms) != 1 || recRep.RecoveredSwarms[0] != cSw.SwarmID {
		t.Fatalf("RecoverDerivedState failed: %+v err=%v", recRep, err)
	}
	if got, ok, err := crashCoord.GetPublishedByCollectID(cCollect); err != nil || !ok || got.State != "published" {
		t.Fatalf("expected recovered published record state=published, got %+v ok=%v err=%v", got, ok, err)
	}

	RecordScenario(t, "R63", "real Git Mode C two-slice swarm, pause/resume, gc --prune=now pin reachability, concurrent lock-free WitnessStore.Append, gen/epoch/collect_id fencing, expired/orphan receipt rejection, concurrent Abort vs Finalize race, ReleasePin state/expiry/owner checks, and RecoverDerivedState + Finalize crash recovery verified")
}

// R64: Real Git bounded speculation: add-then-remove across S1->S2, suffix invalidation,
// ordered publication + landed tree match, monotonic bisection vs non-monotonic refusal.
func TestR64_SpeculationAddRemoveSuffixAndBisection(t *testing.T) {
	ctx := context.Background()
	repo := t.TempDir()
	initGitRepo(t, repo)
	baseOID := commitFiles(t, repo, "B", map[string]string{"src.go": "package main\nfunc main(){}\n"})
	runGit(t, repo, "checkout", "--detach", baseOID)
	c1 := commitFiles(t, repo, "C1", map[string]string{"src.go": "package main\n// s1\nfunc main(){}\n"})
	t1 := runGit(t, repo, "rev-parse", "HEAD^{tree}")
	c2 := commitFiles(t, repo, "C2", map[string]string{"src.go": "package main\n// s2\nfunc main(){}\n"})
	t2 := runGit(t, repo, "rev-parse", "HEAD^{tree}")
	c3 := commitFiles(t, repo, "C3", map[string]string{"src.go": "package main\n// s3\nfunc main(){}\n"})
	t3 := runGit(t, repo, "rev-parse", "HEAD^{tree}")
	runGit(t, repo, "checkout", "--detach", baseOID)
	wfCommit := commitFiles(t, repo, "touch ci workflow", map[string]string{".github/workflows/ci.yml": "name: evil\n"})
	wfTree := runGit(t, repo, "rev-parse", "HEAD^{tree}")
	runGit(t, repo, "checkout", "main")

	_, pubPriv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair spec pub: %v", err)
	}
	_, pubKeyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
	pubSigner := oath.SignerIdentity{Principal: "pub-spec", Role: "publisher", PublicKey: pubLine, KeyID: pubKeyID, Namespaces: []string{oath.SSHSIGNamespaceAdmission}}
	_, verPriv, verLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair spec ver: %v", err)
	}
	_, verKeyID, _ := receipt.ParseOpenSSHPublicKey(verLine)
	verSigner := oath.SignerIdentity{Principal: "ver-spec", Role: "verifier", PublicKey: verLine, KeyID: verKeyID, Namespaces: []string{oath.SSHSIGNamespaceSpec}}

	now := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)

	gp, err := gitplumb.New(repo)
	if err != nil {
		t.Fatalf("gitplumb.New: %v", err)
	}
	pe := policy.NewEngine()
	eng, err := speculation.NewEngineWithConfig(speculation.EngineConfig{
		Git:              gp,
		Policy:           pe,
		AllowedSigners:   []oath.SignerIdentity{pubSigner, verSigner},
		ActiveTrustEpoch: 1,
		NowFn:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("speculation.NewEngineWithConfig: %v", err)
	}
	pol := defaultPolicy(t, pe)
	pol.HardFloors.MinIsolationTier = oath.Tier1
	pol.HardFloors.RequireVerifiedTier2 = false
	pol.DefaultNewCaseFloor.MinIsolationTier = oath.Tier1
	pol.DefaultNewCaseFloor.RequireVerifiedTier2 = false

	makeInvCase := func(id string) oath.InventoryCase {
		return oath.InventoryCase{
			ID: id, Suite: "pkg", Leaf: id, Purpose: "unit", Profile: testProfile,
			PlatformRule: oath.PlatformRule{RequiredPlatforms: []string{testPlatform}},
			Commitment:   pol.HardFloors,
		}
	}
	makePass := func(id string) oath.ObservedCase {
		return oath.ObservedCase{
			ID: id, Package: "pkg", Test: id, Leaf: id, Purpose: "unit",
			Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true,
		}
	}
	signAdm := func(bOID, cOID, cTree string) (*oath.DSSEEnvelope, *oath.AdmissionReceipt) {
		inv := oath.Inventory{SchemaVersion: "oath.inventory/v1", Profile: testProfile, Platform: testPlatform, Cases: []oath.InventoryCase{makeInvCase("T_BASE")}}
		rec := &oath.AdmissionReceipt{
			SchemaVersion: oath.SchemaVersionAdmission, ProjectID: testProjectID, TargetRef: testTargetRef,
			BaseCommit: bOID, CandidateCommit: cOID, CandidateTree: cTree,
			SourceManifestDigest: contractSHA256("manifest"),
			View:                 oath.AuthoritativeView{Mode: "git_only", BaseCommit: bOID, ViewDigest: contractSHA256("view")},
			ActivePolicyDigest:   contractSHA256("pol"), ProposedPolicyDigest: contractSHA256("pol"),
			ExpectedSpecDigest:   contractSHA256("spec"), ActualSpecDigest: contractSHA256("spec"),
			TrustEpoch: 1, RequiredSigners: []string{"verifier-1"},
			AssignmentSnapshot: oath.AssignmentSnapshot{SnapshotID: "snap-1", AuthoritativeLookup: true, AuthoritativeAbsent: true},
			RequiredProfiles:   []string{testProfile}, RequiredVerifiers: []string{testVerifier},
			ExpectedInventory: inv, NextInventory: inv,
			ObservedCases:       []oath.ObservedCase{makePass("T_BASE")},
			SealedGroupIDs:      []string{"grp-1"}, SealedRunIDs: []string{"run-1"},
			ImplEvidenceDigests: []string{contractSHA256("ev-1")},
			Status:              oath.StatusEligible, IssuedAt: now, ExpiresAt: &exp,
		}
		raw, _ := json.Marshal(rec)
		canon, _ := receipt.CanonicalizeJSON(raw)
		env, err := receipt.SignStatement(&oath.InTotoStatement{
			Type: oath.InTotoStatementTypeV1,
			Subject: []oath.InTotoSubject{{Name: testTargetRef, Digest: map[string]string{"sha256": contractSHA256(string(canon))}}},
			PredicateType: oath.PredicateTypeAdmission, Predicate: canon,
		}, oath.SSHSIGNamespaceAdmission, pubKeyID, pubPriv)
		if err != nil {
			t.Fatalf("SignStatement speculation admission: %v", err)
		}
		return env, rec
	}

	initInv := oath.Inventory{Cases: []oath.InventoryCase{makeInvCase("T_BASE")}}
	e1, r1 := signAdm(baseOID, c1, t1)
	e2, r2 := signAdm(c1, c2, t2)
	e3, r3 := signAdm(c2, c3, t3)
	stack := []speculation.StackedTransition{
		{
			ID: "S1", BaseCommit: baseOID, CandidateCommit: c1, CandidateTree: t1,
			Policy: pol, Platform: testPlatform,
			ApprovedAdditions: []oath.InventoryCase{makeInvCase("T_TEMP")},
			ObservedCases:     []oath.ObservedCase{makePass("T_BASE"), makePass("T_TEMP")},
			ReceiptEnvelope:   e1, Receipt: r1,
		},
		{
			ID: "S2", BaseCommit: c1, CandidateCommit: c2, CandidateTree: t2,
			Policy: pol, Platform: testPlatform,
			// T_TEMP omitted without authorized retirement -> MUST be caught!
			ObservedCases:   []oath.ObservedCase{makePass("T_BASE")},
			ReceiptEnvelope: e2, Receipt: r2,
		},
		{
			ID: "S3", BaseCommit: c2, CandidateCommit: c3, CandidateTree: t3,
			Policy: pol, Platform: testPlatform,
			ObservedCases:   []oath.ObservedCase{makePass("T_BASE"), makePass("T_TEMP")},
			ReceiptEnvelope: e3, Receipt: r3,
		},
	}
	results, cacheMap, err := eng.EvaluateStack(ctx, initInv, stack, nil)
	if err != nil {
		t.Fatalf("EvaluateStack: %v", err)
	}
	if !results[0].Passed || results[1].Passed {
		t.Fatalf("expected S1 pass and S2 fail on add-then-remove without retirement: r0=%+v r1=%+v", results[0], results[1])
	}

	// Mutate S2 (middle element!): S1 MUST be reused, while S2 AND suffix S3 MUST be recomputed with InvalidatedBy=="S2"!
	stack[1].ObservedCases = []oath.ObservedCase{makePass("T_BASE"), makePass("T_TEMP")}
	results2, _, err := eng.EvaluateStack(ctx, initInv, stack, cacheMap)
	if err != nil || !results2[0].Passed || !results2[1].Passed || !results2[2].Passed {
		t.Fatalf("expected S1, S2 & S3 pass after fixing S2: r=%+v err=%v", results2, err)
	}
	if results2[0].Recomputed {
		t.Fatalf("expected S1 reused (Recomputed=false) when only S2 changed, got %+v", results2[0])
	}
	if !results2[1].Recomputed || !results2[2].Recomputed || results2[2].InvalidatedBy != "S2" {
		t.Fatalf("expected S2 & suffix S3 recomputed with InvalidatedBy=S2, got r1=%+v r2=%+v", results2[1], results2[2])
	}

	// ChangeClassReviewRequired (.github/workflows/ci.yml) MUST be rejected!
	wfEnv, wfRec := signAdm(baseOID, wfCommit, wfTree)
	wfRes, _, err := eng.EvaluateStack(ctx, initInv, []speculation.StackedTransition{{
		ID: "S-wf", BaseCommit: baseOID, CandidateCommit: wfCommit, CandidateTree: wfTree,
		Policy: pol, Platform: testPlatform, ObservedCases: []oath.ObservedCase{makePass("T_BASE")},
		ReceiptEnvelope: wfEnv, Receipt: wfRec,
	}}, nil)
	if err != nil || wfRes[0].Passed || wfRes[0].ReasonCode != oath.ReasonControlChangeUnapproved {
		t.Fatalf("expected ChangeClassReviewRequired workflow edit rejected, got res=%+v err=%v", wfRes, err)
	}

	// Landed tree mismatch rejection in PublishOrdered!
	badResults := append([]speculation.TransitionEvalResult(nil), results2...)
	badResults[0].CandidateTree = strings.Repeat("f", 40)
	if _, err := eng.PublishOrdered(ctx, testTargetRef, baseOID, badResults, stack); err == nil {
		t.Fatal("expected PublishOrdered to reject mismatched CandidateTree")
	}

	// Ordered publication with tree match and signed AdmissionReceipt envelopes succeeds!
	pubRes, err := eng.PublishOrdered(ctx, testTargetRef, baseOID, results2, stack)
	if err != nil || len(pubRes.PublishedIDs) != 3 {
		t.Fatalf("PublishOrdered failed: %+v err=%v", pubRes, err)
	}

	// Non-monotonic predicate (fails at prefix len 2, passes at prefix len 3!):
	// Bisection MUST be refused without a valid signed monotonic proof!
	nonMonoPred := func(_ context.Context, prefix []speculation.StackedTransition) (bool, *speculation.TransitionEvalResult, error) {
		return len(prefix) == 2, &speculation.TransitionEvalResult{ID: prefix[len(prefix)-1].ID}, nil
	}
	bRefused, err := eng.BisectFailure(ctx, initInv, stack, nonMonoPred, nil)
	if !errors.Is(err, speculation.ErrMonotonicProofRequired) || (bRefused != nil && bRefused.UsedBisection) {
		t.Fatalf("expected non-monotonic bisection refused with ErrMonotonicProofRequired, got res=%+v err=%v", bRefused, err)
	}
	// Signed MonotonicProof bound to StackDomainDigest(stack) enables bisection.
	domDigest, err := speculation.StackDomainDigest(stack)
	if err != nil {
		t.Fatalf("StackDomainDigest: %v", err)
	}
	monoProof := &speculation.MonotonicProof{
		VerifiedMonotonic: true, ProofID: "mono-1", Method: "prefix_closure",
		DomainDigest: domDigest, AttestedBy: verSigner.Principal, KeyID: verKeyID,
	}
	proofDigest, err := speculation.MonotonicProofDigest(monoProof)
	if err != nil {
		t.Fatalf("MonotonicProofDigest: %v", err)
	}
	sigPEM, err := receipt.SignSSHSIG(verPriv, oath.SSHSIGNamespaceSpec, []byte(proofDigest))
	if err != nil {
		t.Fatalf("SignSSHSIG monoProof: %v", err)
	}
	monoProof.SignaturePEM = string(sigPEM)
	monoPred := func(_ context.Context, prefix []speculation.StackedTransition) (bool, *speculation.TransitionEvalResult, error) {
		return len(prefix) >= 2, &speculation.TransitionEvalResult{ID: prefix[len(prefix)-1].ID}, nil
	}
	bRes, err := eng.BisectFailure(ctx, initInv, stack, monoPred, monoProof)
	if err != nil || !bRes.UsedBisection || bRes.FirstFailingIndex != 1 {
		t.Fatalf("expected signed monotonic bisection to locate index 1, got %+v err=%v", bRes, err)
	}

	RecordScenario(t, "R64", "real Git 3-step speculation catches add-then-remove across S1->S2, reuses S1 while recomputing S2+S3 (InvalidatedBy=S2), rejects ChangeClassReviewRequired and tree mismatch, publishes ordered DSSE-verified commits, refuses non-monotonic bisection without proof, and allows signed monotonic proof bisection")
}

// Opt-in positive paths for R03 (Tier 3), R10 (external regression pointer),
// R31 (cross-job signed provenance import), R40 (multi-assignment composition),
// R62 (Phase 4 general signed result cache), plus real Tier-2 bwrap + forge integration.
func TestPhase4_OptInPositivePathsAndSandboxForgeIntegration(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)

	// --- R03 Opt-in Tier 3 HeldOutController ---
	t.Run("R03_Tier3_HeldOutController", func(t *testing.T) {
		candDir := t.TempDir()
		suiteDir := t.TempDir()
		ctrl, err := tier3.NewHeldOutController(tier3.ControllerConfig{
			SuiteDir:            suiteDir,
			CandidateWorkspace:  candDir,
			ColdStart:           true,
			ImmutableBaseDigest: contractSHA256("base-img"),
		}, []tier3.HiddenCase{
			{ID: "H1", Prompt: "sort [3,1,2]", ExpectedAnswer: "[1,2,3]"},
			{ID: "H2", Prompt: "sort [2,2,1]", ExpectedAnswer: "[1,2,2]"},
		})
		if err != nil {
			t.Fatalf("NewHeldOutController: %v", err)
		}
		ctrl.MarkExposedToAgent("H1")
		inter, ok, err := ctrl.NextInteraction("sess-1")
		if err != nil || !ok || inter.CaseID != "H2" {
			t.Fatalf("expected exposed H1 excluded and only H2 served, got inter=%+v ok=%v err=%v", inter, ok, err)
		}
		if _, err := ctrl.SubmitResponse("sess-1", "H2", "[1,2,2]"); err != nil {
			t.Fatalf("SubmitResponse H2: %v", err)
		}
		sum := ctrl.Summary()
		if sum.ExcludedExposed != 1 || sum.EvaluatedHidden != 1 {
			t.Fatalf("unexpected Tier 3 summary: %+v", sum)
		}
		// Symlinked parent directory on SaveExposureLedger MUST be rejected (P0-30),
		// and symlinked SuiteDir resolving inside CandidateWorkspace MUST be rejected.
		symParent := filepath.Join(t.TempDir(), "sym_parent")
		if err := os.Symlink(suiteDir, symParent); err != nil {
			t.Fatalf("symlink suite parent: %v", err)
		}
		if err := ctrl.SaveExposureLedger(filepath.Join(symParent, "exposure.json")); err == nil {
			t.Fatal("expected symlinked parent path to be rejected by tier3.SaveExposureLedger")
		}
		// Symlinked SuiteDir resolving to CandidateWorkspace MUST be rejected.
		symToCand := filepath.Join(t.TempDir(), "suite_to_cand")
		if err := os.Symlink(candDir, symToCand); err != nil {
			t.Fatalf("symlink suite to cand: %v", err)
		}
		if _, err := tier3.NewHeldOutController(tier3.ControllerConfig{
			SuiteDir:            symToCand,
			CandidateWorkspace:  candDir,
			ColdStart:           true,
			ImmutableBaseDigest: contractSHA256("base-img"),
		}, []tier3.HiddenCase{{ID: "H1", Prompt: "p", ExpectedAnswer: "a"}}); err == nil {
			t.Fatal("expected SuiteDir symlink resolving to CandidateWorkspace to be rejected")
		}
		RecordScenario(t, "R03", "opt-in Tier 3 HeldOutController enforces cold-start, one-at-a-time interaction, excludes tainted/exposed case, and rejects symlinked-parent exposure ledger & overlapping SuiteDir")
	})

	// --- R10 Opt-in External Signed Regression Pointer ---
	t.Run("R10_ExternalRegressionPointer", func(t *testing.T) {
		_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("GenerateEd25519Keypair: %v", err)
		}
		_, keyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
		signer := oath.SignerIdentity{Principal: "alice", Role: "maintainer", PublicKey: pubLine, KeyID: keyID, Namespaces: []string{oath.SSHSIGNamespaceSpec}}
		cases := []policy.RegressionCaseEntry{{CaseID: "REG-1", Confirmed: true, ConfirmedBy: "alice", ConfirmationEvidenceDigest: contractSHA256("repro-1")}}
		setDigest, err := policy.ComputeRegressionSetDigest(cases)
		if err != nil {
			t.Fatalf("ComputeRegressionSetDigest: %v", err)
		}
		ptr := policy.RegressionSetPointer{
			SchemaVersion: policy.SchemaVersionRegressionSet,
			ProjectID:     testProjectID, TargetRef: testTargetRef, Revision: 1, SetDigest: setDigest,
			Cases: cases, PublishedAt: now.Add(-time.Minute), ExpiresAt: &exp,
		}
		rawPtr, _ := json.Marshal(ptr)
		env, err := receipt.SignStatement(&oath.InTotoStatement{
			Type: oath.InTotoStatementTypeV1,
			Subject: []oath.InTotoSubject{{Name: "regression-set", Digest: map[string]string{"sha256": setDigest}}},
			PredicateType: oath.PredicateTypeSpecChange,
			Predicate: rawPtr,
		}, oath.SSHSIGNamespaceSpec, keyID, priv)
		if err != nil {
			t.Fatalf("SignStatement: %v", err)
		}
		baseView := oath.AuthoritativeView{Mode: "git_only", BaseCommit: "1111111111111111111111111111111111111111", LedgerCommit: "2222222222222222222222222222222222222222", ViewDigest: contractSHA256("v0")}
		bound, err := policy.VerifyAndBindRegressionPointer(env, []oath.SignerIdentity{signer}, baseView, testProjectID, testTargetRef, now)
		if err != nil || bound.View.ViewDigest == baseView.ViewDigest || bound.View.BaseCommit != baseView.BaseCommit {
			t.Fatalf("external regression pointer must invalidate ViewDigest at same B: bound=%+v err=%v", bound, err)
		}
		// Cross-project mismatch rejected.
		if _, err := policy.VerifyAndBindRegressionPointer(env, []oath.SignerIdentity{signer}, baseView, "other-project", testTargetRef, now); err == nil {
			t.Fatal("expected cross-project regression pointer rejected")
		}
		// Same-revision equivocation (different SetDigest) rejected.
		casesEq := []policy.RegressionCaseEntry{{CaseID: "REG-2", Confirmed: true, ConfirmedBy: "alice", ConfirmationEvidenceDigest: contractSHA256("repro-2")}}
		setDigestEq, _ := policy.ComputeRegressionSetDigest(casesEq)
		ptrEq := ptr
		ptrEq.SetDigest = setDigestEq
		ptrEq.Cases = casesEq
		rawPtrEq, _ := json.Marshal(ptrEq)
		envEq, err := receipt.SignStatement(&oath.InTotoStatement{
			Type: oath.InTotoStatementTypeV1,
			Subject: []oath.InTotoSubject{{Name: "regression-set", Digest: map[string]string{"sha256": setDigestEq}}},
			PredicateType: oath.PredicateTypeSpecChange, Predicate: rawPtrEq,
		}, oath.SSHSIGNamespaceSpec, keyID, priv)
		if err != nil {
			t.Fatalf("SignStatement equivocation: %v", err)
		}
		if _, err := policy.VerifyAndBindRegressionPointer(envEq, []oath.SignerIdentity{signer}, bound.View, testProjectID, testTargetRef, now); err == nil {
			t.Fatal("expected same-revision regression pointer equivocation rejected")
		}
		RecordScenario(t, "R10", "opt-in external signed regression pointer binds expectedProjectID/expectedTargetRef, updates ViewDigest at same B, and rejects cross-project & same-revision equivocation")
	})

	// --- R31 Opt-in Cross-Job Signed Provenance Import ---
	t.Run("R31_CrossJobSignedProvenanceImport", func(t *testing.T) {
		_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("GenerateEd25519Keypair: %v", err)
		}
		_, keyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
		signer := oath.SignerIdentity{Principal: "builder", Role: "verifier", PublicKey: pubLine, KeyID: keyID, Namespaces: []string{oath.SSHSIGNamespaceProvenance}}
		artifact := []byte("compiled-bin-v1")
		manifest := []provenance.ArchiveMember{{Path: "bin/app", Mode: "0755", Size: oath.Counter(len(artifact)), SHA256: contractSHA256(string(artifact))}}
		rec := provenance.ProvenanceRecord{
			SchemaVersion: provenance.SchemaVersionProvenance, ProducerID: "ci-builder",
			ProjectID: testProjectID, Profile: testProfile, Purpose: "ci-gate",
			ArtifactName: "app.tar", ArtifactSHA256: contractSHA256(string(artifact)), ArtifactSize: oath.Counter(len(artifact)),
			BuildInputsDigest: contractSHA256("in"), InvocationDigest: contractSHA256("inv"), EnvironmentDigest: contractSHA256("env"),
			ActualIsolationTier: oath.Tier2, ActualIsolationProps: defaultTier2Props(), TrustDomain: "verifier",
			ArchiveManifest: manifest, IssuedAt: now.Add(-time.Minute), ExpiresAt: &exp,
		}
		env, err := provenance.SignProvenanceRecord(rec, keyID, priv)
		if err != nil {
			t.Fatalf("SignProvenanceRecord: %v", err)
		}
		pol := defaultPolicy(t, policy.NewEngine())
		pol.AllowSelectiveReuse = true
		pol.AllowCrossJobImport = true
		impReq := provenance.ImportVerifyRequest{
			Policy: pol, ProjectID: testProjectID, Profile: testProfile, Purpose: "ci-gate",
			RequiredTier: oath.Tier2, RequiredTrustDomain: "verifier", AllowedSigners: []oath.SignerIdentity{signer}, Now: now,
			ExpectedBuildInputsDigest: rec.BuildInputsDigest, ExpectedInvocationDigest: rec.InvocationDigest, ExpectedEnvironmentDigest: rec.EnvironmentDigest,
			ProducerMappings: []provenance.ProducerMapping{{
				ProducerID: "ci-builder", SchemaFormat: "oath.provenance/v1", AllowedNamespace: oath.SSHSIGNamespaceProvenance,
				AuthorizedRoles: []string{"verifier"}, AuthorizedKeyIDs: []string{keyID},
				BuildInputsField: "build_inputs_digest", InvocationField: "invocation_digest", EnvironmentField: "environment_digest",
				IsolationTierField: "actual_isolation_tier", TrustDomainField: "trust_domain", ArchiveManifestField: "archive_manifest",
				MachineVerified: true,
			}},
		}
		got, err := provenance.VerifyCrossJobImport(env, artifact, manifest, impReq)
		if err != nil || got.ArtifactSHA256 != rec.ArtifactSHA256 {
			t.Fatalf("VerifyCrossJobImport positive path failed: got=%+v err=%v", got, err)
		}
		// Chained dir-prefix symlink escape (a/d1 -> .., a/d2 -> d1/..) MUST be rejected!
		evilManifest := []provenance.ArchiveMember{
			{Path: "a/d1", Mode: "120000", Size: 2, SHA256: contractSHA256(".."), SymlinkTarget: ".."},
			{Path: "a/d2", Mode: "120000", Size: 5, SHA256: contractSHA256("d1/.."), SymlinkTarget: "d1/.."},
		}
		evilRec := rec
		evilRec.ArchiveManifest = evilManifest
		evilEnv, err := provenance.SignProvenanceRecord(evilRec, keyID, priv)
		if err != nil {
			t.Fatalf("SignProvenanceRecord evil: %v", err)
		}
		if _, err := provenance.VerifyCrossJobImport(evilEnv, artifact, evilManifest, impReq); err == nil {
			t.Fatal("expected chained dir-prefix symlink escape (a/d1->.. + a/d2->d1/..) to be rejected")
		}
		RecordScenario(t, "R31", "opt-in cross-job signed provenance import uses SignProvenanceRecord (PredicateTypeProvenance/SSHSIGNamespaceProvenance), checks expected digests, and rejects chained dir-prefix symlink escape")
	})

	// --- R40 Opt-in Multi-Assignment Composition ---
	t.Run("R40_MultiAssignmentComposition", func(t *testing.T) {
		_, approverPriv, approverPub, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("GenerateEd25519Keypair approver: %v", err)
		}
		_, approverKeyID, err := receipt.ParseOpenSSHPublicKey(approverPub)
		if err != nil {
			t.Fatalf("ParseOpenSSHPublicKey approver: %v", err)
		}
		approver := oath.SignerIdentity{
			Principal: "alice", Role: "maintainer", PublicKey: approverPub, KeyID: approverKeyID,
			Namespaces: []string{oath.SSHSIGNamespaceApproval},
		}
		pol := defaultPolicy(t, policy.NewEngine())
		pol.AllowSelectiveReuse = true
		pol.AllowMultiAssignment = true
		mk := func(id, scope string) oath.AssignmentRecord {
			rec := oath.AssignmentRecord{
				Key:                  oath.AssignmentKey{ProjectID: testProjectID, TargetRef: testTargetRef, Provider: "github", ChangeID: id},
				Scope:                scope,
				Revision:             1,
				State:                oath.AssignmentApproved,
				Actor:                "alice",
				ActorRole:            "maintainer",
				EventID:              "ev-" + id,
				ParentSpecDigest:     "parent",
				ProposalDigest:       "prop-" + id,
				CanonicalDeltaDigest: "delta-" + id,
				EffectiveSpecDigest:  "eff-" + id,
				RenderedRevisionHash: "render-" + id,
				ExpiresAt:            &exp,
			}
			msg, err := review.AssignmentApprovalPayload(rec)
			if err != nil {
				t.Fatalf("AssignmentApprovalPayload: %v", err)
			}
			sig, err := receipt.SignSSHSIG(approverPriv, oath.SSHSIGNamespaceApproval, msg)
			if err != nil {
				t.Fatalf("SignSSHSIG assignment: %v", err)
			}
			rec.AuthorizationProof = string(sig)
			return rec
		}
		a1, a2 := mk("pr-1", "spec/auth"), mk("pr-2", "spec/billing")
		combined := review.ComputeDefaultCombinedSpecDigest("parent", []oath.AssignmentRecord{a1, a2})
		snap := oath.AssignmentSnapshot{SnapshotID: "s1", AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{a2, a1}}
		res, err := review.ComposeAssignments(pol, snap, "parent", combined, "", review.CompositionRule{
			AllowDisjointParallel: true, ExpectedAssignmentIDs: []string{"pr-1", "pr-2"}, AllowedSigners: []oath.SignerIdentity{approver},
		}, now)
		if err != nil || res.Status != oath.StatusEligible || !res.SpecApproved || len(res.ApprovalRefs) != 2 {
			t.Fatalf("expected eligible disjoint composition, got %+v err=%v", res, err)
		}
		// Omission rejected.
		if om, _ := review.ComposeAssignments(pol, snap, "parent", combined, "", review.CompositionRule{
			AllowDisjointParallel: true, ExpectedAssignmentIDs: []string{"pr-1", "pr-2", "pr-3"}, AllowedSigners: []oath.SignerIdentity{approver},
		}, now); om.Status == oath.StatusEligible {
			t.Fatalf("expected omitted assignment rejected, got %+v", om)
		}
		// Scope traversal (spec/other/../core) rejected!
		travSnap := oath.AssignmentSnapshot{SnapshotID: "s-trav", AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{mk("pr-1", "spec/core"), mk("pr-2", "spec/other/../core")}}
		if trav, _ := review.ComposeAssignments(pol, travSnap, "parent", combined, "", review.CompositionRule{
			AllowDisjointParallel: true, AllowedSigners: []oath.SignerIdentity{approver},
		}, now); trav.Status != oath.StatusPolicyViolation {
			t.Fatalf("expected scope traversal spec/other/../core rejected, got %+v", trav)
		}
		// Overlapping scopes require signed RuleAuthorizationProof!
		o1, o2 := mk("pr-1", "spec/core"), mk("pr-2", "spec/core/rules")
		ovSnap := oath.AssignmentSnapshot{SnapshotID: "s-ov", AuthoritativeLookup: true, Assignments: []oath.AssignmentRecord{o1, o2}}
		ovCombined := review.ComputeDefaultCombinedSpecDigest("parent", []oath.AssignmentRecord{o2, o1})
		ovRule := review.CompositionRule{
			AllowDisjointParallel: false, ExpectedAssignmentIDs: []string{"pr-1", "pr-2"},
			OrderedChangeIDs: []string{"pr-2", "pr-1"}, AuthorizedCombinedSpecDigest: ovCombined,
			AllowedSigners: []oath.SignerIdentity{approver}, ComputeCombinedSpecDigest: review.ComputeDefaultCombinedSpecDigest,
		}
		if uRes, _ := review.ComposeAssignments(pol, ovSnap, "parent", ovCombined, "", ovRule, now); uRes.Status != oath.StatusPolicyViolation {
			t.Fatalf("expected unsigned overlapping composition rule rejected, got %+v", uRes)
		}
		ovRule.RuleActor = "alice"
		ovRule.RuleActorRole = "maintainer"
		ruleMsg, err := review.CompositionRulePayload("parent", ovRule)
		if err != nil {
			t.Fatalf("CompositionRulePayload: %v", err)
		}
		ruleSig, err := receipt.SignSSHSIG(approverPriv, oath.SSHSIGNamespaceApproval, ruleMsg)
		if err != nil {
			t.Fatalf("SignSSHSIG rule: %v", err)
		}
		ovRule.RuleAuthorizationProof = string(ruleSig)
		if sRes, err := review.ComposeAssignments(pol, ovSnap, "parent", ovCombined, "", ovRule, now); err != nil || sRes.Status != oath.StatusEligible {
			t.Fatalf("expected signed overlapping composition rule eligible, got %+v err=%v", sRes, err)
		}
		RecordScenario(t, "R40", "opt-in multi-assignment composition verifies real SSHSIG AuthorizationProof, signed RuleAuthorizationProof for overlaps, and rejects omissions & spec/other/../core traversal")
	})

	// --- R62 Opt-in Phase 4 General Signed Result Cache ---
	t.Run("R62_GeneralSignedResultCache", func(t *testing.T) {
		_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("GenerateEd25519Keypair: %v", err)
		}
		_, keyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
		signer := oath.SignerIdentity{Principal: "ci", Role: "verifier", PublicKey: pubLine, KeyID: keyID, Namespaces: []string{oath.SSHSIGNamespaceVerifier}}
		rc, err := cache.NewResultCache(t.TempDir(), false, true)
		if err != nil {
			t.Fatalf("NewResultCache: %v", err)
		}
		key := cache.ResultCacheKey{
			Schema: cache.ResultCacheKeySchema, Salt: testSalt, ProjectID: testProjectID,
			TrustDomain: "verifier", TrustEpoch: 1, ActualTier: oath.Tier2, SubjectKind: oath.SubjectKindImplementation,
			ManifestDigest: contractSHA256("m"), CheckedSubjectDigest: contractSHA256("s"),
			ObligationRevision: "rev-1", Purpose: "unit", GroupScopeDigest: contractSHA256("g"),
			DependencyManifestDigest: contractSHA256("d"), ApplicablePolicyDigest: contractSHA256("p"), ApplicableSpecIdentity: "spec-1",
			RequiredInventoryScopeDigest: contractSHA256("i"), DiscoveryRuleDigest: contractSHA256("dr"),
			VerifierID: "v", VerifierBinaryDigest: contractSHA256("vb"), CheckerDigest: contractSHA256("cb"),
			InvocationDigest: contractSHA256("iv"), EnvironmentDigest: contractSHA256("ev"),
			Platform: testPlatform, Profile: testProfile, IsolationRequirements: "tier2", ReplayRequirements: "none",
			AllowedAssumptions: []string{"linux"}, Bounds: 10, Seed: "s1", ExtraInputs: map[string]string{"k": "v"},
		}
		obsBinding, err := key.ComputeObservableBindingDigest()
		if err != nil {
			t.Fatalf("ComputeObservableBindingDigest: %v", err)
		}
		key.ObservableInputsDigest = obsBinding
		out := &oath.VerifierOutcome{
			SchemaVersion: oath.SchemaVersionVerifierOutcome, ProjectID: testProjectID, SubjectKind: oath.SubjectKindImplementation,
			ManifestDigest: key.ManifestDigest, Purpose: key.Purpose, Group: "g", ObligationRevision: key.ObligationRevision,
			DependencyManifestDigest: key.DependencyManifestDigest, PolicyDigest: key.ApplicablePolicyDigest, SpecIdentity: key.ApplicableSpecIdentity,
			TrustEpoch: key.TrustEpoch, Salt: key.Salt, ObservableInputsDigest: key.ObservableInputsDigest, RunID: "r1", ShardID: "0",
			VerifierID: key.VerifierID, VerifierBinaryDigest: key.VerifierBinaryDigest, CheckerID: "gotest", CheckerDigest: key.CheckerDigest,
			InvocationDigest: key.InvocationDigest, EnvironmentDigest: key.EnvironmentDigest, Platform: key.Platform, Profile: key.Profile,
			ActualIsolationTier: oath.Tier2, ActualIsolationProps: defaultTier2Props(), TrustDomain: key.TrustDomain,
			EvidenceKind: "go_test_json", OracleIndependence: "protected_blackbox", IndependentObserver: true, Complete: true,
			Bounds: key.Bounds, Seed: key.Seed, ReplayStatus: "not_applicable", ObservedAssumptions: key.AllowedAssumptions,
			DomainVerdict: oath.VerdictPass, ExecutionError: oath.NullExecutionError(),
			Implementation: &oath.ImplOutcomePayload{
				ProducingCommit: "1111111111111111111111111111111111111111", CandidateTree: "2222222222222222222222222222222222222222",
				SourceManifest: oath.SourceManifest{SchemaVersion: oath.SchemaVersionSourceManifest, TreeOID: "2222222222222222222222222222222222222222", Digest: key.ManifestDigest},
				TestedObjectDigest: key.CheckedSubjectDigest, EffectiveConfigDigest: contractSHA256("cfg"), ExpectedScope: []string{"pkg"},
				ObservedCases: []oath.ObservedCase{{ID: "T1", Package: "pkg", Test: "T1", Leaf: "T1", Purpose: "unit", Status: oath.CasePass, TerminalCount: 1, Platform: testPlatform, Independent: true}},
			},
		}
		rawOut, _ := json.Marshal(out)
		env, err := receipt.SignStatement(&oath.InTotoStatement{
			Type: oath.InTotoStatementTypeV1,
			Subject: []oath.InTotoSubject{{Name: key.ProjectID, Digest: map[string]string{"sha256": key.ManifestDigest}}},
			PredicateType: oath.PredicateTypeVerifierOutcome, Predicate: rawOut,
		}, oath.SSHSIGNamespaceVerifier, keyID, priv)
		if err != nil {
			t.Fatalf("SignStatement: %v", err)
		}
		opts := cache.LookupOptions{
			AllowedSigners: []oath.SignerIdentity{signer}, RequiredRoles: []string{"verifier"},
			ExpectedSalt: key.Salt, ExpectedObservableDigest: key.ObservableInputsDigest,
			ExpectedPolicyDigest: key.ApplicablePolicyDigest, ExpectedSpecIdentity: key.ApplicableSpecIdentity,
			ExpectedManifestDigest: key.ManifestDigest, ExpectedTrustEpoch: key.TrustEpoch,
			RequiredTier: oath.Tier2, Now: now,
		}
		if err := rc.Store(key, env, opts); err != nil {
			t.Fatalf("cache.Store: %v", err)
		}
		hit, err := rc.Lookup(key, opts)
		if err != nil || !hit.Hit {
			t.Fatalf("expected cache hit with re-verification, got hit=%+v err=%v", hit, err)
		}
		// Wrong ExpectedTrustEpoch invalidates hit!
		badEpoch := opts
		badEpoch.ExpectedTrustEpoch = 2
		if miss, err := rc.Lookup(key, badEpoch); err == nil && miss.Hit {
			t.Fatalf("expected TrustEpoch mismatch to prevent cache hit, got %+v", miss)
		}
		// Salt mismatch invalidates hit.
		badSalt := opts
		badSalt.ExpectedSalt = "other-salt"
		if miss, err := rc.Lookup(key, badSalt); err == nil && miss.Hit {
			t.Fatalf("expected salt mismatch to prevent cache hit, got %+v", miss)
		}
		// Kill-switch disables cache immediately.
		rc.Disable()
		if miss, err := rc.Lookup(key, opts); err != nil || miss.Hit {
			t.Fatalf("expected kill-switch to miss, got %+v err=%v", miss, err)
		}
		RecordScenario(t, "R62", "opt-in Phase 4 signed ResultCache binds TrustEpoch & ComputeObservableBindingDigest, requires Complete+VerifiedTier2, re-verifies DSSE on hit, invalidates on salt/epoch change, and honors kill-switch")
	})

	// --- Real sandbox.Tier2Launcher + forge integration ---
	t.Run("RealSandboxTier2AndForgeIntegration", func(t *testing.T) {
		ctx := context.Background()
		launcher, props, err := sandbox.NewTier2Launcher(ctx)
		if err != nil {
			t.Fatalf("NewTier2Launcher: %v", err)
		}
		if !props.VerifiedTier2() {
			t.Fatalf("expected VerifiedTier2 on this host, got %+v", props)
		}
		modRepo := t.TempDir()
		initGitRepo(t, modRepo)
		commitOID := commitFiles(t, modRepo, "init clean module", map[string]string{
			"go.mod":     "module example.com/inttest\n\ngo 1.24\n",
			"add.go":     "package inttest\nfunc Add(a,b int) int { return a+b }\n",
			"add_test.go": "package inttest\nimport \"testing\"\nfunc TestAdd(t *testing.T){ if Add(1,2)!=3 { t.Fatal() } }\n",
		})
		_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
		if err != nil {
			t.Fatalf("GenerateEd25519Keypair: %v", err)
		}
		_, keyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
		outcome, env, err := launcher.AttestRun(ctx, sandbox.AttestConfig{
			Run: sandbox.RunConfig{
				ProjectID: testProjectID, RunID: "r-int-1", RepoDir: modRepo, CommitOID: commitOID,
				Packages: []string{"./..."}, Platform: runtime.GOOS + "/" + runtime.GOARCH,
				Profile: testProfile, Purpose: "unit", Group: testGroup, TrustDomain: "verifier",
				Timeout: 30 * time.Second,
			},
			ObligationRevision: "rev-1", DependencyManifestDigest: contractSHA256("deps"),
			PolicyDigest: contractSHA256("pol"), SpecIdentity: "spec-1", TrustEpoch: 1, Salt: testSalt,
			VerifierID: "gotest-tier2", CheckerID: "gotest", OracleIndependence: "protected_blackbox",
			EffectiveConfigDigest: contractSHA256("cfg"), Bounds: 1, ReplayStatus: "not_applicable",
			KeyID: keyID, SigningKey: priv,
		})
		if err != nil || outcome == nil || env == nil || !outcome.ActualIsolationProps.VerifiedTier2() {
			t.Fatalf("Tier2Launcher.AttestRun failed: outcome=%+v env=%v err=%v", outcome, env != nil, err)
		}
		rawOut, err := json.Marshal(outcome)
		if err != nil {
			t.Fatalf("marshal sandbox outcome: %v", err)
		}
		if _, err := receipt.ValidateVerifierOutcome(rawOut, outcome.Salt, outcome.ObservableInputsDigest); err != nil {
			t.Fatalf("sandbox outcome failed ValidateVerifierOutcome: %v", err)
		}

		// Forge integration: GitHubClient, ForgejoClient, AtomicPushPublisher.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(r.URL.Path, "/repos/o/r/branches/"):
				fmt.Fprint(w, `{"protected":true,"protection":{"required_status_checks":{"strict":true}}}`)
			case strings.Contains(r.URL.Path, "/repos/o/r/rules/branches/"):
				fmt.Fprint(w, `[]`)
			case strings.HasSuffix(r.URL.Path, "/repos/o/r"):
				fmt.Fprint(w, `{"id":1,"name":"r","owner":{"login":"o","type":"Organization"},"default_branch":"main","allow_merge_commit":false,"allow_squash_merge":false,"allow_rebase_merge":false}`)
			case strings.Contains(r.URL.Path, "/branch_protections/"):
				fmt.Fprint(w, `{"branch_name":"main","enable_push":false,"enable_merge_whitelist":true}`)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		gh := &forge.GitHubClient{BaseURL: srv.URL, Token: "tok", Owner: "o", Repo: "r", HTTPClient: srv.Client()}
		if rep, err := gh.ProbeRepoCapabilities(ctx, testTargetRef); err != nil || rep.Forge != "github" {
			t.Fatalf("GitHubClient.ProbeRepoCapabilities failed: rep=%+v err=%v", rep, err)
		}
		fj := &forge.ForgejoClient{BaseURL: srv.URL, Token: "tok", Owner: "o", Repo: "r", HTTPClient: srv.Client()}
		if rep, err := fj.ProbeCapabilities(ctx, testTargetRef); err != nil || rep.Forge != "forgejo" {
			t.Fatalf("ForgejoClient.ProbeCapabilities failed: rep=%+v err=%v", rep, err)
		}

		// Real bare-remote AtomicPushPublisher.
		bare := t.TempDir()
		runGit(t, bare, "init", "--bare", "-b", "main")
		work := t.TempDir()
		initGitRepo(t, work)
		b := commitFiles(t, work, "base", map[string]string{"f.txt": "1\n"})
		c := commitFiles(t, work, "cand", map[string]string{"f.txt": "2\n"})
		runGit(t, work, "remote", "add", "origin", "file://"+bare)
		runGit(t, work, "push", "origin", b+":refs/heads/main")
		pub := &forge.AtomicPushPublisher{RepoDir: work, AllowFileProtocol: true}
		if err := pub.PushAtomic(ctx, forge.AtomicPushRequest{
			Remote: "origin", TargetRef: testTargetRef, BaseOID: b, CandOID: c,
		}); err != nil {
			t.Fatalf("AtomicPushPublisher.PushAtomic failed: %v", err)
		}
		if got := runGit(t, bare, "rev-parse", "refs/heads/main"); got != c {
			t.Fatalf("bare remote main=%s, want %s", got, c)
		}
	})
}
