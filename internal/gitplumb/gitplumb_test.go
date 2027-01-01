package gitplumb_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.name", "Test Author")
	runGit(t, dir, "config", "user.email", "test@example.com")
	runGit(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test Author",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test Author",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func runGitStdin(t *testing.T, dir string, stdin []byte, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, dir, rel, content string, perm os.FileMode) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestNewAndHardenedEnv(t *testing.T) {
	if _, err := gitplumb.New(""); err == nil {
		t.Fatal("expected error for empty repoRoot")
	}
	if _, err := gitplumb.New(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing repoRoot")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := gitplumb.New(f); err == nil {
		t.Fatal("expected error for file repoRoot")
	}

	repo := initTestRepo(t)
	writeFile(t, repo, "a.txt", "hello\n", 0o644)
	runGit(t, repo, "add", "a.txt")
	runGit(t, repo, "commit", "-m", "init")

	// Inject hostile GIT_CONFIG_COUNT / diff.external / core.hooksPath env vars.
	t.Setenv("GIT_CONFIG_COUNT", "2")
	t.Setenv("GIT_CONFIG_KEY_0", "diff.external")
	t.Setenv("GIT_CONFIG_VALUE_0", "/bin/false")
	t.Setenv("GIT_CONFIG_KEY_1", "core.pager")
	t.Setenv("GIT_CONFIG_VALUE_1", "/bin/false")
	runGit(t, repo, "config", "diff.external", "/bin/false")
	runGit(t, repo, "config", "core.pager", "/bin/false")

	writeFile(t, repo, "b.txt", "world\n", 0o644)
	runGit(t, repo, "add", "b.txt")
	runGit(t, repo, "commit", "-m", "second")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	diffs, err := c.DiffTree(ctx, "HEAD~1", "HEAD")
	if err != nil {
		t.Fatalf("DiffTree must ignore hostile env/config: %v", err)
	}
	if len(diffs) != 1 || diffs[0].Status != "A" || diffs[0].NewPath != "b.txt" {
		t.Fatalf("unexpected diffs: %+v", diffs)
	}
}

func TestVersionRevParseTreeParentsAncestor(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "f.txt", "1\n", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "c1")
	c1 := runGit(t, repo, "rev-parse", "HEAD")

	writeFile(t, repo, "f.txt", "2\n", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "c2")
	c2 := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "checkout", "-b", "side", c1)
	writeFile(t, repo, "s.txt", "side\n", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "c3")
	c3 := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "checkout", "main")
	runGit(t, repo, "merge", "--no-ff", "-m", "merge", "side")
	m := runGit(t, repo, "rev-parse", "HEAD")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	ver, err := c.Version(ctx)
	if err != nil || ver == "" {
		t.Fatalf("Version failed: ver=%q err=%v", ver, err)
	}
	if _, err := c.RevParse(ctx, "-flag"); err == nil {
		t.Fatal("expected rejection of option-like rev")
	}
	gotC1, err := c.RevParse(ctx, c1)
	if err != nil || gotC1 != c1 {
		t.Fatalf("RevParse c1: got %q err %v", gotC1, err)
	}
	t1, err := c.CommitTree(ctx, c1)
	if err != nil || t1 != runGit(t, repo, "rev-parse", c1+"^{tree}") {
		t.Fatalf("CommitTree mismatch: %q %v", t1, err)
	}
	p1, err := c.CommitParents(ctx, c1)
	if err != nil || len(p1) != 0 {
		t.Fatalf("root parents should be empty: %v %v", p1, err)
	}
	pm, err := c.CommitParents(ctx, m)
	if err != nil || len(pm) != 2 || pm[0] != c2 || pm[1] != c3 {
		t.Fatalf("merge parents mismatch: got %v want [%s %s] err %v", pm, c2, c3, err)
	}
	anc, err := c.IsAncestor(ctx, c1, m)
	if err != nil || !anc {
		t.Fatalf("expected c1 ancestor of m: %v %v", anc, err)
	}
	notAnc, err := c.IsAncestor(ctx, c2, c3)
	if err != nil || notAnc {
		t.Fatalf("expected c2 NOT ancestor of c3: %v %v", notAnc, err)
	}
}

func TestReadBlobAt(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "sub/hello world.txt", "abc123", 0o644)
	writeFile(t, repo, "sub/[glob]*.txt", "literal", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "init")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	b, err := c.ReadBlobAt(ctx, "HEAD", "sub/hello world.txt")
	if err != nil || string(b) != "abc123" {
		t.Fatalf("ReadBlobAt space path: %q %v", b, err)
	}
	bg, err := c.ReadBlobAt(ctx, "HEAD", "sub/[glob]*.txt")
	if err != nil || string(bg) != "literal" {
		t.Fatalf("ReadBlobAt glob literal path: %q %v", bg, err)
	}
	if _, err := c.ReadBlobAt(ctx, "HEAD", "../escape"); err == nil {
		t.Fatal("expected escaping path rejection")
	}
	if _, err := c.ReadBlobAt(ctx, "HEAD", "sub"); err == nil {
		t.Fatal("expected error reading directory as blob")
	}
	if _, err := c.ReadBlobAt(ctx, "HEAD", "missing.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist, got %v", err)
	}
}

func TestBuildSourceManifestSameTreeDistinctCommitR45(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "a.go", "package a\n", 0o644)
	writeFile(t, repo, "run.sh", "#!/bin/sh\necho hi\n", 0o755)
	if err := os.Symlink("nonexistent-target/file", filepath.Join(repo, "link")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "commit A")
	cA := runGit(t, repo, "rev-parse", "HEAD")
	treeA := runGit(t, repo, "rev-parse", "HEAD^{tree}")

	// Mint a second commit with the EXACT same tree SHA (git_beleg.py R45).
	cB := runGit(t, repo, "commit-tree", treeA, "-p", cA, "-m", "commit B same tree")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	mA, err := c.BuildSourceManifest(ctx, cA, false, false)
	if err != nil {
		t.Fatalf("manifest A: %v", err)
	}
	mB, err := c.BuildSourceManifest(ctx, cB, false, false)
	if err != nil {
		t.Fatalf("manifest B: %v", err)
	}

	if mA.TreeOID != mB.TreeOID {
		t.Fatalf("expected identical TreeOID, got %s vs %s", mA.TreeOID, mB.TreeOID)
	}
	if mA.CommitOID == mB.CommitOID {
		t.Fatalf("expected distinct CommitOID")
	}
	if mA.Digest == mB.Digest {
		t.Fatalf("R45 violation: distinct commits with identical tree must produce distinct manifest digests (%s)", mA.Digest)
	}

	// Verify sorted raw paths, mode preservation, and symlink target byte hashing.
	byPath := make(map[string]oath.SourceManifestEntry)
	for i, e := range mA.Entries {
		pb, err := base64.StdEncoding.DecodeString(e.PathBase64)
		if err != nil {
			t.Fatalf("bad base64: %v", err)
		}
		if i > 0 {
			prev, _ := base64.StdEncoding.DecodeString(mA.Entries[i-1].PathBase64)
			if bytes.Compare(prev, pb) >= 0 {
				t.Fatalf("entries not strictly sorted by raw path bytes: %q >= %q", prev, pb)
			}
		}
		byPath[string(pb)] = e
	}
	if byPath["run.sh"].GitMode != "100755" {
		t.Fatalf("expected 100755 for run.sh, got %s", byPath["run.sh"].GitMode)
	}
	wantLinkHash := sha256Hex("nonexistent-target/file")
	if byPath["link"].GitMode != "120000" || byPath["link"].SHA256 != wantLinkHash {
		t.Fatalf("symlink hash mismatch: got %+v want sha256=%s", byPath["link"], wantLinkHash)
	}
}

func TestBuildSourceManifestSubmoduleAndLFS(t *testing.T) {
	// Submodule test (mode 160000 inserted via update-index --cacheinfo).
	repo := initTestRepo(t)
	writeFile(t, repo, "main.go", "package main\n", 0o644)
	runGit(t, repo, "add", "main.go")
	runGit(t, repo, "commit", "-m", "base")
	base := runGit(t, repo, "rev-parse", "HEAD")

	runGit(t, repo, "update-index", "--add", "--cacheinfo", "160000,"+base+",submod")
	runGit(t, repo, "commit", "-m", "add submodule")
	subCommit := runGit(t, repo, "rev-parse", "HEAD")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	if _, err := c.BuildSourceManifest(ctx, subCommit, false, false); err == nil {
		t.Fatal("expected submodule rejection when allowSubmodules=false")
	}
	mSub, err := c.BuildSourceManifest(ctx, subCommit, true, false)
	if err != nil {
		t.Fatalf("expected submodule allowed: %v", err)
	}
	foundSub := false
	for _, e := range mSub.Entries {
		pb, _ := base64.StdEncoding.DecodeString(e.PathBase64)
		if string(pb) == "submod" && e.GitMode == "160000" && e.SubmoduleOID == base {
			foundSub = true
		}
	}
	if !foundSub {
		t.Fatalf("submodule entry missing or malformed: %+v", mSub.Entries)
	}

	// LFS pointer test.
	repoLFS := initTestRepo(t)
	lfsPtr := "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n"
	writeFile(t, repoLFS, "weights.bin", lfsPtr, 0o644)
	runGit(t, repoLFS, "add", ".")
	runGit(t, repoLFS, "commit", "-m", "lfs pointer")
	cLFS, err := gitplumb.New(repoLFS)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cLFS.BuildSourceManifest(ctx, "HEAD", false, false); err == nil {
		t.Fatal("expected LFS pointer rejection when allowLFS=false")
	}
	mLFS, err := cLFS.BuildSourceManifest(ctx, "HEAD", false, true)
	if err != nil {
		t.Fatalf("expected LFS allowed: %v", err)
	}
	if len(mLFS.Entries) != 1 || !mLFS.Entries[0].LFSPointer {
		t.Fatalf("expected LFSPointer=true, got %+v", mLFS.Entries)
	}
}

func TestDiffTree(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "keep.txt", "same\n", 0o644)
	writeFile(t, repo, "mod.txt", "v1\n", 0o644)
	writeFile(t, repo, "del.txt", "gone\n", 0o644)
	writeFile(t, repo, "old.txt", "this is unique rename content\nline2\nline3\n", 0o644)
	writeFile(t, repo, "typechg", "was file\n", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "base")
	base := runGit(t, repo, "rev-parse", "HEAD")

	writeFile(t, repo, "mod.txt", "v2\n", 0o644)
	writeFile(t, repo, "add.txt", "new\n", 0o644)
	_ = os.Remove(filepath.Join(repo, "del.txt"))
	_ = os.Rename(filepath.Join(repo, "old.txt"), filepath.Join(repo, "new.txt"))
	_ = os.Remove(filepath.Join(repo, "typechg"))
	if err := os.Symlink("keep.txt", filepath.Join(repo, "typechg")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "-A")
	runGit(t, repo, "commit", "-m", "cand")
	cand := runGit(t, repo, "rev-parse", "HEAD")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	same, err := c.DiffTree(ctx, base, base)
	if err != nil || len(same) != 0 {
		t.Fatalf("identical trees should have empty diff: %v %v", same, err)
	}

	diffs, err := c.DiffTree(ctx, base, cand)
	if err != nil {
		t.Fatalf("DiffTree: %v", err)
	}
	statuses := make(map[string]oath.GitDiffEntry)
	for _, d := range diffs {
		key := d.NewPath
		if key == "" {
			key = d.OldPath
		}
		statuses[key] = d
	}
	if statuses["add.txt"].Status != "A" {
		t.Fatalf("expected A for add.txt, got %+v", statuses["add.txt"])
	}
	if statuses["mod.txt"].Status != "M" {
		t.Fatalf("expected M for mod.txt, got %+v", statuses["mod.txt"])
	}
	if statuses["del.txt"].Status != "D" || statuses["del.txt"].OldPath != "del.txt" {
		t.Fatalf("expected D for del.txt, got %+v", statuses["del.txt"])
	}
	if statuses["new.txt"].Status != "R" || statuses["new.txt"].OldPath != "old.txt" {
		t.Fatalf("expected R for old.txt->new.txt, got %+v", statuses["new.txt"])
	}
	if statuses["typechg"].Status != "T" || statuses["typechg"].NewMode != "120000" || statuses["typechg"].SymlinkTarget != "keep.txt" {
		t.Fatalf("expected T symlink for typechg, got %+v", statuses["typechg"])
	}
}

func TestMaterializeIsolatedCheckout(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "src/main.go", "package main\n", 0o644)
	writeFile(t, repo, "scripts/run.sh", "#!/bin/sh\n", 0o755)
	// Include .gitattributes export-ignore to prove we don't obey git archive exclusions.
	writeFile(t, repo, ".gitattributes", "src/main.go export-ignore\n", 0o644)
	if err := os.Symlink("../src/main.go", filepath.Join(repo, "scripts/link.go")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "clean")
	cleanCommit := runGit(t, repo, "rev-parse", "HEAD")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Clean checkout succeeds and preserves export-ignored file, exec bit, and safe symlink.
	dest := filepath.Join(t.TempDir(), "out")
	if err := c.MaterializeIsolatedCheckout(ctx, cleanCommit, dest); err != nil {
		t.Fatalf("MaterializeIsolatedCheckout: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dest, "src/main.go")); err != nil || string(b) != "package main\n" {
		t.Fatalf("export-ignore file must be materialized: %v %q", err, b)
	}
	if info, err := os.Stat(filepath.Join(dest, "scripts/run.sh")); err != nil || info.Mode()&0o100 == 0 {
		t.Fatalf("exec bit lost: %v %v", err, info)
	}
	if tgt, err := os.Readlink(filepath.Join(dest, "scripts/link.go")); err != nil || tgt != "../src/main.go" {
		t.Fatalf("safe internal symlink mismatch: %q %v", tgt, err)
	}

	// Refuse non-empty destDir.
	if err := c.MaterializeIsolatedCheckout(ctx, cleanCommit, dest); err == nil {
		t.Fatal("expected refusal for non-empty destDir")
	}

	// Escaping symlink (relative ../../etc/passwd).
	if err := os.Symlink("../../etc/passwd", filepath.Join(repo, "scripts/escape")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "scripts/escape")
	runGit(t, repo, "commit", "-m", "escape symlink")
	escCommit := runGit(t, repo, "rev-parse", "HEAD")
	if err := c.MaterializeIsolatedCheckout(ctx, escCommit, filepath.Join(t.TempDir(), "esc")); err == nil {
		t.Fatal("expected rejection of escaping relative symlink")
	}

	// Case-folding collision built via raw mktree so it works on case-sensitive Linux FS.
	blobOID := runGitStdin(t, repo, []byte("x"), "hash-object", "-w", "--stdin")
	caseTree := runGitStdin(t, repo, []byte("100644 blob "+blobOID+"\tFoo.txt\n100644 blob "+blobOID+"\tfoo.txt\n"), "mktree")
	caseCommit := runGit(t, repo, "commit-tree", caseTree, "-m", "case collision")
	if err := c.MaterializeIsolatedCheckout(ctx, caseCommit, filepath.Join(t.TempDir(), "case")); err == nil {
		t.Fatal("expected rejection of case-folding collision")
	}

	// Unicode NFC vs NFD collision via raw mktree.
	nfc := "caf\u00e9.txt"
	nfd := "cafe\u0301.txt"
	uniTree := runGitStdin(t, repo, []byte("100644 blob "+blobOID+"\t"+nfc+"\n100644 blob "+blobOID+"\t"+nfd+"\n"), "mktree")
	uniCommit := runGit(t, repo, "commit-tree", uniTree, "-m", "unicode collision")
	if err := c.MaterializeIsolatedCheckout(ctx, uniCommit, filepath.Join(t.TempDir(), "uni")); err == nil {
		t.Fatal("expected rejection of Unicode NFC/NFD collision")
	}
}

func TestConditionalUpdateRef(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "f", "1", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "c1")
	c1 := runGit(t, repo, "rev-parse", "HEAD")

	writeFile(t, repo, "f", "2", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "c2")
	c2 := runGit(t, repo, "rev-parse", "HEAD")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	ref := "refs/heads/oath-target"
	if err := c.ConditionalUpdateRef(ctx, ref, c1, ""); err != nil {
		t.Fatalf("create ref failed: %v", err)
	}
	// Creating again with expectedOldOID="" MUST fail!
	if err := c.ConditionalUpdateRef(ctx, ref, c2, ""); err == nil {
		t.Fatal("expected failure when ref already exists")
	}
	// Updating with wrong old OID MUST fail!
	if err := c.ConditionalUpdateRef(ctx, ref, c2, c2); err == nil {
		t.Fatal("expected failure with stale expectedOldOID")
	}
	// Updating with correct old OID succeeds!
	if err := c.ConditionalUpdateRef(ctx, ref, c2, c1); err != nil {
		t.Fatalf("conditional update c1->c2 failed: %v", err)
	}
	got, err := c.RevParse(ctx, ref)
	if err != nil || got != c2 {
		t.Fatalf("ref value mismatch: got %q want %q err %v", got, c2, err)
	}
}

func TestProbeCapabilities(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "f", "1", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "c1")
	c1 := runGit(t, repo, "rev-parse", "HEAD")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := c.ProbeCapabilities(context.Background(), "refs/heads/main")
	if err != nil {
		t.Fatalf("ProbeCapabilities: %v", err)
	}
	if !probe.GitMeetsMinimum {
		t.Fatalf("expected git >= 2.38, got %s", probe.GitVersion)
	}
	if !probe.SupportsMergeTree {
		t.Fatal("expected SupportsMergeTree=true")
	}
	if !probe.SupportsAtomicPush {
		t.Fatal("expected SupportsAtomicPush=true")
	}
	if probe.BaseCommit != c1 {
		t.Fatalf("BaseCommit mismatch: got %s want %s", probe.BaseCommit, c1)
	}
	if probe.RecommendedMode != oath.ModeObserve {
		t.Fatalf("expected honest ModeObserve (B1), got %s", probe.RecommendedMode)
	}
	if probe.SoleParentEnforceable {
		t.Fatal("local probe must not claim SoleParentEnforceable=true")
	}
	if len(probe.Blockers) == 0 {
		t.Fatal("expected honest blockers describing unverified forge properties")
	}
}

func TestChainedSymlinkEscapeAndCycleRejectedP008(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "src/ok.txt", "ok\n", 0o644)
	if err := os.MkdirAll(filepath.Join(repo, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Exact Neon exploit: dir/rootlink -> .. and escape -> dir/rootlink/../..
	if err := os.Symlink("..", filepath.Join(repo, "dir/rootlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dir/rootlink/../..", filepath.Join(repo, "escape")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "chained escape")
	chainCommit := runGit(t, repo, "rev-parse", "HEAD")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dest := filepath.Join(t.TempDir(), "out")
	if err := c.MaterializeIsolatedCheckout(ctx, chainCommit, dest); err == nil {
		t.Fatal("P0-08: expected rejection of chained symlink escape dir/rootlink/../..")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonEscapingSymlinkOrCollision {
			t.Fatalf("expected ReasonEscapingSymlinkOrCollision, got %v", err)
		}
	}

	// Multi-hop chain escape: a/l1 -> ../b/l2, b/l2 -> .., escape2 -> a/l1/../..
	repo2 := initTestRepo(t)
	if err := os.MkdirAll(filepath.Join(repo2, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo2, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../b/l2", filepath.Join(repo2, "a/l1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("..", filepath.Join(repo2, "b/l2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a/l1/../..", filepath.Join(repo2, "escape2")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo2, "add", ".")
	runGit(t, repo2, "commit", "-m", "multi-hop escape")
	c2, err := gitplumb.New(repo2)
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.MaterializeIsolatedCheckout(ctx, "HEAD", filepath.Join(t.TempDir(), "out2")); err == nil {
		t.Fatal("P0-08: expected rejection of multi-hop chained symlink escape")
	}

	// Cycle: loop1 -> loop2, loop2 -> loop1
	repo3 := initTestRepo(t)
	if err := os.Symlink("loop2", filepath.Join(repo3, "loop1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop1", filepath.Join(repo3, "loop2")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo3, "add", ".")
	runGit(t, repo3, "commit", "-m", "symlink cycle")
	c3, err := gitplumb.New(repo3)
	if err != nil {
		t.Fatal(err)
	}
	if err := c3.MaterializeIsolatedCheckout(ctx, "HEAD", filepath.Join(t.TempDir(), "out3")); err == nil {
		t.Fatal("P0-08: expected rejection of symlink cycle")
	}

	// Valid internal chained symlink MUST still succeed.
	repo4 := initTestRepo(t)
	writeFile(t, repo4, "a/real.txt", "real\n", 0o644)
	if err := os.MkdirAll(filepath.Join(repo4, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo4, "c"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../a/real.txt", filepath.Join(repo4, "b/l1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../b/l1", filepath.Join(repo4, "c/l2")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo4, "add", ".")
	runGit(t, repo4, "commit", "-m", "valid internal chain")
	c4, err := gitplumb.New(repo4)
	if err != nil {
		t.Fatal(err)
	}
	dest4 := filepath.Join(t.TempDir(), "out4")
	if err := c4.MaterializeIsolatedCheckout(ctx, "HEAD", dest4); err != nil {
		t.Fatalf("valid internal symlink chain should materialize: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dest4, "c/l2")); err != nil || string(got) != "real\n" {
		t.Fatalf("reading materialized valid symlink chain failed: %q %v", got, err)
	}
}

func TestReadBlobAtRejectsSymlinkP116(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "real.json", `{"ok":true}`, 0o644)
	if err := os.Symlink("real.json", filepath.Join(repo, "policy.json")); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "symlink policy")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadBlobAt(context.Background(), "HEAD", "policy.json"); err == nil {
		t.Fatal("P1-16: ReadBlobAt must reject mode 120000 symlink")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonEscapingSymlinkOrCollision {
			t.Fatalf("unexpected error for ReadBlobAt symlink: %v", err)
		}
	}
}

func TestMaterializeRejectsLFSPointerP125(t *testing.T) {
	repo := initTestRepo(t)
	lfsPtr := "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n"
	writeFile(t, repo, "weights.bin", lfsPtr, 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "lfs")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "lfs_out")
	if err := c.MaterializeIsolatedCheckout(context.Background(), "HEAD", dest); err == nil {
		t.Fatal("P1-25: expected MaterializeIsolatedCheckout to reject LFS pointer")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonPolicyViolation {
			t.Fatalf("unexpected error for LFS checkout: %v", err)
		}
	}
}

func TestManifestDigestUsesRFC8785P115(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "a<b&c>.txt", "hello\n", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "jcs")

	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	m, err := c.BuildSourceManifest(context.Background(), "HEAD", false, false)
	if err != nil {
		t.Fatal(err)
	}
	type canonicalEntry struct {
		GitMode      string `json:"git_mode"`
		LFSPointer   bool   `json:"lfs_pointer,omitempty"`
		ObjectType   string `json:"object_type"`
		PathBase64   string `json:"path_base64"`
		SHA256       string `json:"sha256"`
		SubmoduleOID string `json:"submodule_oid,omitempty"`
	}
	type canonicalManifest struct {
		CommitOID     string           `json:"commit_oid"`
		Entries       []canonicalEntry `json:"entries"`
		SchemaVersion string           `json:"schema_version"`
		TreeOID       string           `json:"tree_oid"`
	}
	cm := canonicalManifest{
		CommitOID:     m.CommitOID,
		Entries:       make([]canonicalEntry, len(m.Entries)),
		SchemaVersion: m.SchemaVersion,
		TreeOID:       m.TreeOID,
	}
	for i, e := range m.Entries {
		cm.Entries[i] = canonicalEntry{
			GitMode:      e.GitMode,
			LFSPointer:   e.LFSPointer,
			ObjectType:   e.ObjectType,
			PathBase64:   e.PathBase64,
			SHA256:       e.SHA256,
			SubmoduleOID: e.SubmoduleOID,
		}
	}
	want, err := receipt.SHA256Canonical(cm)
	if err != nil {
		t.Fatal(err)
	}
	if m.Digest != want {
		t.Fatalf("P1-15: manifest digest %s != RFC 8785 digest %s", m.Digest, want)
	}
}

func TestTrailingDotSpaceCollisionAndInvalidUTF8P201(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "init.txt", "x", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "init")
	blobOID := runGitStdin(t, repo, []byte("x"), "hash-object", "-w", "--stdin")

	// Windows trailing dot collision: go.mod vs go.mod.
	dotTree := runGitStdin(t, repo, []byte("100644 blob "+blobOID+"\tgo.mod\n100644 blob "+blobOID+"\tgo.mod.\n"), "mktree")
	dotCommit := runGit(t, repo, "commit-tree", dotTree, "-m", "dot collision")
	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.MaterializeIsolatedCheckout(context.Background(), dotCommit, filepath.Join(t.TempDir(), "dot")); err == nil {
		t.Fatal("P2-01: expected rejection of go.mod vs go.mod. collision")
	}

	// Windows trailing space collision: go.mod vs "go.mod "
	spaceTree := runGitStdin(t, repo, []byte("100644 blob "+blobOID+"\tgo.mod\n100644 blob "+blobOID+"\tgo.mod \n"), "mktree")
	spaceCommit := runGit(t, repo, "commit-tree", spaceTree, "-m", "space collision")
	if err := c.MaterializeIsolatedCheckout(context.Background(), spaceCommit, filepath.Join(t.TempDir(), "space")); err == nil {
		t.Fatal("P2-01: expected rejection of go.mod vs 'go.mod ' collision")
	}

	// Invalid UTF-8 path rejected.
	badEntry := append([]byte("100644 blob "+blobOID+"\tbad"), 0xff, '\n')
	badTree := runGitStdin(t, repo, badEntry, "mktree")
	badCommit := runGit(t, repo, "commit-tree", badTree, "-m", "bad utf8")
	if err := c.MaterializeIsolatedCheckout(context.Background(), badCommit, filepath.Join(t.TempDir(), "utf8")); err == nil {
		t.Fatal("P2-01: expected rejection of invalid UTF-8 path")
	}
}

func TestNewSanitizesAmbientPATHP205(t *testing.T) {
	repo := initTestRepo(t)
	writeFile(t, repo, "f.txt", "1\n", 0o644)
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "init")

	evilDir := t.TempDir()
	evilGit := filepath.Join(evilDir, "git")
	if err := os.WriteFile(evilGit, []byte("#!/bin/sh\necho PWNED >&2\nexit 99\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(evilDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	// Prepend "." and empty entry before real PATH; sanitized PATH must ignore them.
	t.Setenv("PATH", ".::"+os.Getenv("PATH"))
	c, err := gitplumb.New(repo)
	if err != nil {
		t.Fatalf("New with relative PATH failed: %v", err)
	}
	if ver, err := c.Version(context.Background()); err != nil || strings.Contains(ver, "PWNED") {
		t.Fatalf("P2-05: relative PATH entry executed Trojan git: ver=%q err=%v", ver, err)
	}
}
