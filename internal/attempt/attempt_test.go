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
