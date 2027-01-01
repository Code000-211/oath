package attempt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func initTestRepo(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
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
	if err := os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "delete-me.txt"), []byte("gone soon\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "staged-edit.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "initial")
	head := run("rev-parse", "HEAD")
	return dir, head
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestCaptureDeletesSymlinksUnusualPathsAndStagedOnly(t *testing.T) {
	ctx := context.Background()
	repo, baseOID := initTestRepo(t)

	// Stage a blob-only edit to staged-edit.txt without changing working tree bytes.
	cmd := exec.Command("git", "hash-object", "-w", "--stdin")
	cmd.Dir = repo
	cmd.Stdin = strings.NewReader("v2-staged-only\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	v2OID := strings.TrimSpace(string(out))
	gitCmd(t, repo, "update-index", "--cacheinfo", "100644,"+v2OID+",staged-edit.txt")

	// Refresh snapshot of real index AFTER our deliberate staged-only setup.
	indexPath := filepath.Join(repo, ".git", "index")
	indexBefore, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}

	// Delete a tracked file.
	if err := os.Remove(filepath.Join(repo, "delete-me.txt")); err != nil {
		t.Fatal(err)
	}

	// Add a symlink and hash raw target bytes.
	symlinkTarget := "../target with spaces/café.txt"
	symlinkPath := filepath.Join(repo, "link-to-target")
	if err := os.Symlink(symlinkTarget, symlinkPath); err != nil {
		t.Fatal(err)
	}
	wantSymHash := sha256.Sum256([]byte(symlinkTarget))

	// Add unusual paths: spaces, quotes, unicode, leading dash.
	unusualPaths := []string{
		"dir with spaces/file \"quoted\".txt",
		"üñîçødê/αβγ.txt",
		"-leading-dash.txt",
	}
	for _, rel := range unusualPaths {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("payload:"+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Add an executable script.
	if err := os.WriteFile(filepath.Join(repo, "run.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	idxPath := filepath.Join(t.TempDir(), "derived-index.json")
	idx, err := NewDerivedIndex(idxPath, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewCheckpointManager(repo, idx)
	if err != nil {
		t.Fatal(err)
	}

	rec, err := mgr.Capture(ctx, "ws-alpha", baseOID, DefaultCaptureOptions())
	if err != nil {
		t.Fatalf("Capture failed: %v", err)
	}
	if rec.Provisional || rec.ConcurrentEdit {
		t.Fatalf("expected clean checkpoint, got provisional=%v concurrent=%v", rec.Provisional, rec.ConcurrentEdit)
	}
	if !strings.HasPrefix(rec.RefName, AttemptRefPrefix+"ws-alpha/"+rec.CommitOID) {
		t.Fatalf("unexpected refName %q", rec.RefName)
	}

	// Verify real .git/index is byte-for-byte untouched.
	indexAfter, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(indexBefore, indexAfter) {
		t.Fatalf("real .git/index was mutated during Capture!")
	}

	// Verify deleted path recorded and absent from checkpoint tree (NUL-safe check).
	if len(rec.DeletedPaths) != 1 || rec.DeletedPaths[0] != "delete-me.txt" {
		t.Fatalf("expected delete-me.txt deleted, got %v", rec.DeletedPaths)
	}
	rawTreeCmd := exec.Command("git", "ls-tree", "-r", "-z", "--name-only", rec.CommitOID)
	rawTreeCmd.Dir = repo
	rawTreeOut, err := rawTreeCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	treeFileSet := make(map[string]bool)
	for _, b := range bytes.Split(rawTreeOut, []byte{0}) {
		if len(b) > 0 {
			treeFileSet[string(b)] = true
		}
	}
	if treeFileSet["delete-me.txt"] {
		t.Fatalf("delete-me.txt still present in checkpoint tree")
	}
	for _, rel := range unusualPaths {
		if !treeFileSet[rel] {
			t.Fatalf("unusual path %q missing from checkpoint tree: %v", rel, treeFileSet)
		}
	}

	// Verify symlink target raw bytes hashed and stored as 120000 blob.
	var foundSym, foundStaged, foundExec bool
	for _, e := range rec.Entries {
		if e.Path == "link-to-target" {
			foundSym = true
			if e.GitMode != "120000" || e.Kind != "symlink" {
				t.Fatalf("unexpected symlink entry: %+v", e)
			}
			if e.ContentSHA256 != hex.EncodeToString(wantSymHash[:]) {
				t.Fatalf("symlink raw target hash mismatch: got %s want %s", e.ContentSHA256, hex.EncodeToString(wantSymHash[:]))
			}
		}
		if e.Path == "staged-edit.txt" {
			foundStaged = true
			if !e.StagedOnly || e.BlobOID != v2OID {
				t.Fatalf("expected staged-only v2 blob %s, got %+v", v2OID, e)
			}
		}
		if e.Path == "run.sh" {
			foundExec = true
			if e.GitMode != "100755" || e.Kind != "exec" {
				t.Fatalf("expected exec mode 100755, got %+v", e)
			}
		}
	}
	if !foundSym || !foundStaged || !foundExec {
		t.Fatalf("missing expected entries: sym=%v staged=%v exec=%v", foundSym, foundStaged, foundExec)
	}

	// Verify staged-edit.txt content in checkpoint tree is v2-staged-only.
	gotStaged := gitCmd(t, repo, "show", rec.CommitOID+":staged-edit.txt")
	if gotStaged != "v2-staged-only" {
		t.Fatalf("checkpoint staged-edit.txt = %q, want v2-staged-only", gotStaged)
	}

	// Verify index close before running verifier.
	verifierRan := false
	if err := mgr.RunWithIndexClosed(ctx, func() error {
		if !idx.IsClosed() {
			return errors.New("index must be closed before verifier runs")
		}
		verifierRan = true
		return nil
	}); err != nil || !verifierRan {
		t.Fatalf("RunWithIndexClosed failed: ran=%v err=%v", verifierRan, err)
	}
	idx.Reopen()

	// Delete AND corrupt derived index, then rebuild 100% cleanly from Git refs.
	if err := os.Remove(idxPath); err != nil {
		t.Fatal(err)
	}
	if _, hit, err := idx.Get(rec.CommitOID); err != nil || hit {
		t.Fatalf("expected clean miss after index deletion, got hit=%v err=%v", hit, err)
	}
	if err := os.WriteFile(idxPath, []byte("{corrupted json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, hit, err := idx.Get(rec.CommitOID); err != nil || hit {
		t.Fatalf("expected clean miss on corrupted index, got hit=%v err=%v", hit, err)
	}

	rebuiltCount, err := mgr.RebuildIndex(ctx)
	if err != nil {
		t.Fatalf("RebuildIndex failed: %v", err)
	}
	if rebuiltCount != 1 {
		t.Fatalf("expected 1 rebuilt checkpoint, got %d", rebuiltCount)
	}
	got, hit, err := idx.Get(rec.CommitOID)
	if err != nil || !hit {
		t.Fatalf("expected hit after rebuild, got hit=%v err=%v", hit, err)
	}
	if got.TreeOID != rec.TreeOID || got.MetadataDigest != rec.MetadataDigest || len(got.Entries) != len(rec.Entries) {
		t.Fatalf("rebuilt record mismatch: got %+v want %+v", got, rec)
	}
}

func TestConcurrentEditDetection(t *testing.T) {
	ctx := context.Background()
	repo, baseOID := initTestRepo(t)
	mgr, err := NewCheckpointManager(repo, nil)
	if err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(repo, "keep.txt")
	opts := DefaultCaptureOptions()
	opts.preVerifyHook = func() {
		_ = os.WriteFile(target, []byte("mutated-mid-capture!\n"), 0o644)
	}

	rec, err := mgr.Capture(ctx, "ws-race", baseOID, opts)
	if !errors.Is(err, ErrConcurrentEdit) {
		t.Fatalf("expected ErrConcurrentEdit, got %v", err)
	}
	if !rec.Provisional || !rec.ConcurrentEdit {
		t.Fatalf("expected provisional concurrent-edit flag, got %+v", rec)
	}
	if len(rec.ChangedPaths) != 1 || rec.ChangedPaths[0] != "keep.txt" {
		t.Fatalf("expected keep.txt in ChangedPaths, got %v", rec.ChangedPaths)
	}
	// Default KeepProvisional=false must NOT pin a torn read under refs/oath/attempts.
	refs := gitCmd(t, repo, "for-each-ref", AttemptRefPrefix)
	if refs != "" {
		t.Fatalf("expected no pinned ref for rejected torn capture, got %q", refs)
	}

	// With KeepProvisional=true, it pins as provisional while still returning ErrConcurrentEdit.
	opts.KeepProvisional = true
	opts.preVerifyHook = func() {
		_ = os.WriteFile(target, []byte("mutated-again!\n"), 0o644)
	}
	rec2, err := mgr.Capture(ctx, "ws-race", baseOID, opts)
	if !errors.Is(err, ErrConcurrentEdit) {
		t.Fatalf("expected ErrConcurrentEdit with KeepProvisional, got %v", err)
	}
	if !rec2.Provisional || rec2.CommitOID == "" || rec2.RefName == "" {
		t.Fatalf("expected pinned provisional checkpoint, got %+v", rec2)
	}
}

func TestDerivedIndexLockContentionFallback(t *testing.T) {
	ctx := context.Background()
	repo, baseOID := initTestRepo(t)
	idxPath := filepath.Join(t.TempDir(), "contended.json")
	idx, err := NewDerivedIndex(idxPath, 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewCheckpointManager(repo, idx)
	if err != nil {
		t.Fatal(err)
	}

	// Hold exclusive flock externally to simulate contention.
	lockFile, err := os.OpenFile(idx.LockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockFile.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	start := time.Now()
	rec, err := mgr.Capture(ctx, "ws-contend", baseOID, DefaultCaptureOptions())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Capture should succeed despite index contention, got %v", err)
	}
	if !rec.IndexContended {
		t.Fatalf("expected IndexContended=true under flock contention")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("bounded open timeout failed: took %v", elapsed)
	}

	// Get falls back to clean cache miss without blocking.
	if _, hit, err := idx.Get(rec.CommitOID); err != nil || hit {
		t.Fatalf("expected cache miss under contention, got hit=%v err=%v", hit, err)
	}

	// Release external lock and verify clean rebuild recovers the checkpoint.
	_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
	_ = lockFile.Close()

	count, err := mgr.RebuildIndex(ctx)
	if err != nil || count != 1 {
		t.Fatalf("RebuildIndex after contention failed: count=%d err=%v", count, err)
	}
	got, hit, err := idx.Get(rec.CommitOID)
	if err != nil || !hit || got.CommitOID != rec.CommitOID {
		t.Fatalf("expected indexed record after rebuild, got hit=%v err=%v rec=%+v", hit, err, got)
	}
}

func TestP107AndP202AttemptHardeningRegressions(t *testing.T) {
	ctx := context.Background()
	repo, baseOID := initTestRepo(t)
	mgr, err := NewCheckpointManager(repo, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Reject .lock suffix (case-insensitive) and trailing '.' as GateError(StatusPolicyViolation, ReasonInvalidSignatureOrSchema).
	for _, badWS := range []string{"foo.lock", "BAR.LOCK", "ws.", "../evil", "a/b", "-dash"} {
		_, err := mgr.Capture(ctx, badWS, baseOID, DefaultCaptureOptions())
		if err == nil {
			t.Fatalf("expected invalid workspace %q to be rejected", badWS)
		}
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonInvalidSignatureOrSchema {
			t.Fatalf("workspace %q: expected GateError(policy_violation, invalid_signature_or_schema), got %v", badWS, err)
		}
	}

	// 2. Staged-only NEW file removed from working tree MUST be captured (not dropped).
	newStagedPath := filepath.Join(repo, "staged-new.txt")
	if err := os.WriteFile(newStagedPath, []byte("brand new staged\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "staged-new.txt")
	stagedNewOID := gitCmd(t, repo, "ls-files", "-s", "staged-new.txt")
	stagedNewOID = strings.Fields(stagedNewOID)[1]
	if err := os.Remove(newStagedPath); err != nil {
		t.Fatal(err)
	}

	// 3. Nested sub/.git/ directory MUST be skipped without failing git update-index.
	nestedGitDir := filepath.Join(repo, "nested", ".git")
	if err := os.MkdirAll(nestedGitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedGitDir, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	opts := DefaultCaptureOptions()
	opts.Now = fixedTime
	rec1, err := mgr.Capture(ctx, "ws-hardened", baseOID, opts)
	if err != nil {
		t.Fatalf("Capture failed: %v", err)
	}

	var sawStagedNew bool
	for _, e := range rec1.Entries {
		if e.Path == "staged-new.txt" {
			sawStagedNew = true
			if !e.StagedOnly || e.BlobOID != stagedNewOID {
				t.Fatalf("unexpected staged-new entry: %+v", e)
			}
		}
		if strings.Contains(e.Path, ".git") {
			t.Fatalf("nested .git path leaked into checkpoint entries: %s", e.Path)
		}
	}
	if !sawStagedNew {
		t.Fatalf("staged-only new file was dropped!")
	}
	if got := gitCmd(t, repo, "show", rec1.CommitOID+":staged-new.txt"); got != "brand new staged" {
		t.Fatalf("checkpoint staged-new.txt = %q, want 'brand new staged'", got)
	}

	// 4. Re-capturing identical checkpoint OID (same Now & working tree) MUST be idempotent.
	rec2, err := mgr.Capture(ctx, "ws-hardened", baseOID, opts)
	if err != nil {
		t.Fatalf("idempotent re-Capture failed: %v", err)
	}
	if rec2.CommitOID != rec1.CommitOID {
		t.Fatalf("expected identical commit OID %s, got %s", rec1.CommitOID, rec2.CommitOID)
	}

	// 5. readCheckpointCommit MUST reject tampered metadata_digest, wrong tree, wrong parent, wrong workspace.
	if _, err := mgr.ListFromRefs(ctx, "ws-hardened"); err != nil {
		t.Fatalf("valid ListFromRefs failed: %v", err)
	}
	// Pin a forged commit with valid JSON schema but wrong metadata_digest under ws-forged.
	forgedRec := CheckpointRecord{
		SchemaVersion:  SchemaVersionAttempt,
		Workspace:      "ws-forged",
		BaseOID:        baseOID,
		TreeOID:        rec1.TreeOID,
		MetadataDigest: strings.Repeat("0", 64),
		CapturedAt:     fixedTime,
	}
	forgedRaw, err := receipt.CanonicalizeJSON(mustMarshalRecord(&forgedRec))
	if err != nil {
		t.Fatal(err)
	}
	msg := "oath-checkpoint ws-forged\n\n" + string(forgedRaw) + "\n"
	ctCmd := exec.Command("git", "commit-tree", rec1.TreeOID, "-p", baseOID)
	ctCmd.Dir = repo
	ctCmd.Stdin = strings.NewReader(msg)
	ctCmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
	)
	forgedCommitRaw, err := ctCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	forgedCommit := strings.TrimSpace(string(forgedCommitRaw))
	gitCmd(t, repo, "update-ref", AttemptRefPrefix+"ws-forged/"+forgedCommit, forgedCommit)
	if _, err := mgr.ListFromRefs(ctx, "ws-forged"); err == nil {
		t.Fatalf("expected ListFromRefs to reject tampered metadata_digest")
	}

	// Also reject workspace mismatch against refName even with valid metadata_digest.
	mismatchRec := CheckpointRecord{
		SchemaVersion: SchemaVersionAttempt,
		Workspace:     "ws-other",
		BaseOID:       baseOID,
		TreeOID:       rec1.TreeOID,
		CapturedAt:    fixedTime,
	}
	mDig, err := receipt.SHA256Canonical(&mismatchRec)
	if err != nil {
		t.Fatal(err)
	}
	mismatchRec.MetadataDigest = mDig
	mRaw, err := receipt.CanonicalizeJSON(mustMarshalRecord(&mismatchRec))
	if err != nil {
		t.Fatal(err)
	}
	ctCmd2 := exec.Command("git", "commit-tree", rec1.TreeOID, "-p", baseOID)
	ctCmd2.Dir = repo
	ctCmd2.Stdin = strings.NewReader("oath-checkpoint ws-other\n\n" + string(mRaw) + "\n")
	ctCmd2.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t",
	)
	mismatchCommitRaw, err := ctCmd2.Output()
	if err != nil {
		t.Fatal(err)
	}
	mismatchCommit := strings.TrimSpace(string(mismatchCommitRaw))
	gitCmd(t, repo, "update-ref", AttemptRefPrefix+"ws-mismatch/"+mismatchCommit, mismatchCommit)
	if _, err := mgr.ListFromRefs(ctx, "ws-mismatch"); err == nil {
		t.Fatalf("expected ListFromRefs to reject workspace-to-ref mismatch")
	}

	// 6. DerivedIndex: 0o700 dir perms, symlink rejection on path & lockPath, 16 MiB size cap.
	secDir := filepath.Join(t.TempDir(), "idxdir")
	realTarget := filepath.Join(t.TempDir(), "target.json")
	if err := os.WriteFile(realTarget, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symIdxPath := filepath.Join(secDir, "idx.json")
	if err := os.Symlink(realTarget, symIdxPath); err != nil {
		t.Fatal(err)
	}
	symIdx, err := NewDerivedIndex(symIdxPath, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := symIdx.Put(*rec1); err == nil {
		t.Fatalf("expected DerivedIndex.Put to reject symlink index path")
	}

	symLockDir := filepath.Join(t.TempDir(), "lockdir")
	if err := os.MkdirAll(symLockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockIdxPath := filepath.Join(symLockDir, "idx.json")
	if err := os.Symlink(realTarget, lockIdxPath+".lock"); err != nil {
		t.Fatal(err)
	}
	symLockIdx, err := NewDerivedIndex(lockIdxPath, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := symLockIdx.Put(*rec1); err == nil {
		t.Fatalf("expected DerivedIndex.Put to reject symlink lock path")
	}

	// Check 0o700 dir perms on freshly created directory.
	permDir := filepath.Join(t.TempDir(), "new-private-dir")
	permIdx, err := NewDerivedIndex(filepath.Join(permDir, "idx.json"), 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := permIdx.Put(*rec1); err != nil {
		t.Fatalf("permIdx.Put failed: %v", err)
	}
	di, err := os.Stat(permDir)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected 0o700 index dir perms, got %o", di.Mode().Perm())
	}

	// Oversized index (>16 MiB) rejected cleanly in loadUnlocked (treated as miss by Get).
	oversized := filepath.Join(t.TempDir(), "huge.json")
	f, err := os.Create(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxDerivedIndexBytes + 1024); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	hugeIdx, err := NewDerivedIndex(oversized, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hugeIdx.loadUnlocked(); err == nil {
		t.Fatalf("expected loadUnlocked to reject oversized index file")
	}
}
