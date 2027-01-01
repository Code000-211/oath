package gitplumb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

var _ oath.GitPlumbing = (*Client)(nil)

const (
	minGitMajor   = 2
	minGitMinor   = 38
	lfsHeaderLine = "version https://git-lfs.github.com/spec/v1"
)

type manifestCacheKey struct {
	commitOID       string
	allowSubmodules bool
	allowLFS        bool
}

// Client provides hardened, NUL-safe Git >= 2.38 plumbing operations.
type Client struct {
	repoRoot      string
	gitBin        string
	pathEnv       string
	manifestMu    sync.Mutex
	manifestCache map[manifestCacheKey]*oath.SourceManifest
}

// New constructs a hardened GitPlumbing client bound to repoRoot.
func New(repoRoot string) (*Client, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return nil, errors.New("gitplumb: repoRoot must not be empty")
	}
	abs, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("gitplumb: abs repoRoot: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("gitplumb: stat repoRoot: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("gitplumb: repoRoot is not a directory: %s", abs)
	}
	pathEnv := sanitizePATH(os.Getenv("PATH"))
	gitBin, err := lookPathInCleanPATH("git", pathEnv)
	if err != nil {
		return nil, fmt.Errorf("gitplumb: git binary not found: %w", err)
	}
	return &Client{
		repoRoot:      abs,
		gitBin:        gitBin,
		pathEnv:       pathEnv,
		manifestCache: make(map[manifestCacheKey]*oath.SourceManifest),
	}, nil
}

func lookPathInCleanPATH(file, cleanPATH string) (string, error) {
	for _, dir := range filepath.SplitList(cleanPATH) {
		cand := filepath.Join(dir, file)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
}

// sanitizePATH keeps only unique absolute directory entries from raw PATH,
// stripping empty, relative (e.g. "."), and NUL-containing entries (P2-05).
func sanitizePATH(raw string) string {
	const fallback = "/usr/bin:/bin"
	if raw == "" {
		return fallback
	}
	parts := filepath.SplitList(raw)
	seen := make(map[string]struct{}, len(parts))
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || strings.IndexByte(p, 0) >= 0 || !filepath.IsAbs(p) {
			continue
		}
		norm := filepath.Clean(p)
		if !filepath.IsAbs(norm) {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		clean = append(clean, norm)
	}
	if len(clean) == 0 {
		return fallback
	}
	return strings.Join(clean, string(os.PathListSeparator))
}

func (c *Client) RepoRoot() string {
	return c.repoRoot
}

// hardenedEnv builds a strictly allowlisted environment for Git subprocesses,
// stripping GIT_CONFIG_COUNT/KEY_*/VALUE_*, hooks, filters, and loader overrides.
func (c *Client) hardenedEnv(extra ...string) []string {
	env := []string{
		"PATH=" + c.pathEnv,
		"HOME=/nonexistent",
		"XDG_CONFIG_HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_REPLACE_REF_BASE=refs/oath-no-replace-never/",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_PAGER=cat",
		"LC_ALL=C",
		"TZ=UTC",
	}
	return append(env, extra...)
}

func (c *Client) hardenedArgs(literalPathspecs bool, subArgs ...string) []string {
	args := []string{
		"-C", c.repoRoot,
		"--no-replace-objects",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.autocrlf=false",
		"-c", "core.safecrlf=false",
		"-c", "core.eol=lf",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.quotePath=false",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.excludesFile=/dev/null",
		"-c", "core.symlinks=true",
		"-c", "diff.external=",
		"-c", "diff.noprefix=false",
		"-c", "diff.mnemonicPrefix=false",
		"-c", "gpg.program=/dev/null",
		"-c", "advice.detachedHead=false",
		"-c", "protocol.file.allow=never",
		"-c", "safe.bareRepository=all",
		"-c", "safe.directory=" + c.repoRoot,
	}
	if literalPathspecs {
		args = append(args, "--literal-pathspecs")
	}
	return append(args, subArgs...)
}

func (c *Client) run(ctx context.Context, stdin []byte, literalPathspecs bool, subArgs ...string) ([]byte, []byte, int, error) {
	args := c.hardenedArgs(literalPathspecs, subArgs...)
	cmd := exec.CommandContext(ctx, c.gitBin, args...)
	cmd.Env = c.hardenedEnv()
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
			return stdout.Bytes(), stderr.Bytes(), exitCode, err
		}
		return stdout.Bytes(), stderr.Bytes(), -1, err
	}
	return stdout.Bytes(), stderr.Bytes(), exitCode, nil
}

func validateRevArg(rev string) error {
	if rev == "" {
		return errors.New("gitplumb: revision must not be empty")
	}
	if strings.HasPrefix(rev, "-") {
		return fmt.Errorf("gitplumb: revision must not start with '-': %q", rev)
	}
	if strings.IndexByte(rev, 0) >= 0 {
		return errors.New("gitplumb: revision must not contain NUL byte")
	}
	return nil
}

func isValidHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return true
}

func isZeroOID(s string) bool {
	if !isValidHexOID(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (c *Client) Version(ctx context.Context) (string, error) {
	stdout, stderr, _, err := c.run(ctx, nil, false, "--version")
	if err != nil {
		return "", fmt.Errorf("gitplumb: git --version: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	raw := strings.TrimSpace(string(stdout))
	const prefix = "git version "
	if strings.HasPrefix(raw, prefix) {
		return strings.TrimSpace(raw[len(prefix):]), nil
	}
	return raw, nil
}

func parseMajorMinor(ver string) (int, int, bool) {
	ver = strings.TrimSpace(ver)
	ver = strings.TrimPrefix(ver, "git version ")
	parts := strings.Split(ver, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err := strconv.Atoi(leadingDigits(parts[0]))
	if err != nil {
		return 0, 0, false
	}
	minor, err := strconv.Atoi(leadingDigits(parts[1]))
	if err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

func leadingDigits(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

func meetsMinGitVersion(ver string) bool {
	maj, min, ok := parseMajorMinor(ver)
	if !ok {
		return false
	}
	return maj > minGitMajor || (maj == minGitMajor && min >= minGitMinor)
}

func (c *Client) RevParse(ctx context.Context, rev string) (string, error) {
	if err := validateRevArg(rev); err != nil {
		return "", err
	}
	stdout, stderr, _, err := c.run(ctx, nil, false, "rev-parse", "--verify", "--end-of-options", rev)
	if err != nil {
		return "", fmt.Errorf("gitplumb: rev-parse %q: %w: %s", rev, err, strings.TrimSpace(string(stderr)))
	}
	oid := strings.TrimSpace(string(stdout))
	if !isValidHexOID(oid) {
		return "", fmt.Errorf("gitplumb: rev-parse %q returned invalid OID %q", rev, oid)
	}
	return strings.ToLower(oid), nil
}

func (c *Client) CommitTree(ctx context.Context, commitOID string) (string, error) {
	if err := validateRevArg(commitOID); err != nil {
		return "", err
	}
	// Verify commitOID resolves to a commit object first.
	if _, err := c.RevParse(ctx, commitOID+"^{commit}"); err != nil {
		return "", fmt.Errorf("gitplumb: not a commit %q: %w", commitOID, err)
	}
	return c.RevParse(ctx, commitOID+"^{tree}")
}

func (c *Client) CommitParents(ctx context.Context, commitOID string) ([]string, error) {
	resolved, err := c.RevParse(ctx, commitOID+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("gitplumb: commit parents %q: %w", commitOID, err)
	}
	stdout, stderr, _, err := c.run(ctx, nil, false, "rev-list", "--parents", "-n", "1", resolved)
	if err != nil {
		return nil, fmt.Errorf("gitplumb: rev-list --parents %q: %w: %s", resolved, err, strings.TrimSpace(string(stderr)))
	}
	fields := strings.Fields(strings.TrimSpace(string(stdout)))
	if len(fields) == 0 {
		return nil, fmt.Errorf("gitplumb: empty rev-list output for %s", resolved)
	}
	parents := make([]string, 0, len(fields)-1)
	for _, p := range fields[1:] {
		parents = append(parents, strings.ToLower(p))
	}
	return parents, nil
}

func (c *Client) ReadBlobAt(ctx context.Context, commitOrTree, relPath string) ([]byte, error) {
	if err := validateRevArg(commitOrTree); err != nil {
		return nil, err
	}
	if isEscapingRelPath(relPath) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("invalid or escaping blob path %q", relPath), false, nil)
	}
	treeOID, err := c.RevParse(ctx, commitOrTree+"^{tree}")
	if err != nil {
		return nil, fmt.Errorf("gitplumb: resolve tree for %q: %w", commitOrTree, err)
	}
	stdout, stderr, _, err := c.run(ctx, nil, true, "ls-tree", "-z", "--full-tree", treeOID, "--", relPath)
	if err != nil {
		return nil, fmt.Errorf("gitplumb: ls-tree %q:%q: %w: %s", treeOID, relPath, err, strings.TrimSpace(string(stderr)))
	}
	entries, err := parseLSTreeZ(stdout)
	if err != nil {
		return nil, err
	}
	if len(entries) != 1 || string(entries[0].path) != relPath {
		return nil, os.ErrNotExist
	}
	ent := entries[0]
	if ent.mode == "120000" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("path %q is a symlink (mode 120000), refusing to read as blob", relPath), false, nil)
	}
	if ent.objType != "blob" {
		return nil, fmt.Errorf("gitplumb: path %q is %s (mode %s), not a blob", relPath, ent.objType, ent.mode)
	}
	blobs, err := c.catFileBatch(ctx, []string{ent.oid})
	if err != nil {
		return nil, err
	}
	obj, ok := blobs[ent.oid]
	if !ok || obj.objType != "blob" {
		return nil, fmt.Errorf("gitplumb: missing blob %s for path %q", ent.oid, relPath)
	}
	return obj.data, nil
}

func (c *Client) IsAncestor(ctx context.Context, ancestorOID, descendantOID string) (bool, error) {
	aOID, err := c.RevParse(ctx, ancestorOID+"^{commit}")
	if err != nil {
		return false, err
	}
	dOID, err := c.RevParse(ctx, descendantOID+"^{commit}")
	if err != nil {
		return false, err
	}
	_, stderr, code, err := c.run(ctx, nil, false, "merge-base", "--is-ancestor", aOID, dOID)
	if err == nil && code == 0 {
		return true, nil
	}
	if code == 1 {
		return false, nil
	}
	return false, fmt.Errorf("gitplumb: merge-base --is-ancestor: %w: %s", err, strings.TrimSpace(string(stderr)))
}

func (c *Client) ConditionalUpdateRef(ctx context.Context, refName, newOID, expectedOldOID string) error {
	if err := validateRefName(refName); err != nil {
		return err
	}
	if !isValidHexOID(newOID) {
		return fmt.Errorf("gitplumb: invalid newOID %q", newOID)
	}
	oldOID := expectedOldOID
	if oldOID == "" {
		// Explicit zero OID asserts ref does NOT currently exist (empty string in
		// update-ref --stdin would skip checking the old value!).
		oldOID = strings.Repeat("0", len(newOID))
	} else if !isValidHexOID(oldOID) || len(oldOID) != len(newOID) {
		return fmt.Errorf("gitplumb: invalid expectedOldOID %q", expectedOldOID)
	}
	newOID = strings.ToLower(newOID)
	oldOID = strings.ToLower(oldOID)

	var stdin bytes.Buffer
	stdin.WriteString("start\x00")
	stdin.WriteString("update ")
	stdin.WriteString(refName)
	stdin.WriteByte(0)
	stdin.WriteString(newOID)
	stdin.WriteByte(0)
	stdin.WriteString(oldOID)
	stdin.WriteByte(0)
	stdin.WriteString("prepare\x00commit\x00")

	_, stderr, _, err := c.run(ctx, stdin.Bytes(), false, "update-ref", "--stdin", "-z")
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if strings.Contains(msg, "is at ") || strings.Contains(msg, "expected ") || strings.Contains(msg, "cannot lock ref") || strings.Contains(msg, "already exists") {
			return oath.NewGateError(oath.StatusStale, oath.ReasonHeadAdvanced,
				fmt.Sprintf("conditional ref update failed for %s: %s", refName, msg), false, err)
		}
		return fmt.Errorf("gitplumb: update-ref %s: %w: %s", refName, err, msg)
	}
	return nil
}

func validateRefName(refName string) error {
	if refName == "" || !strings.HasPrefix(refName, "refs/") {
		return fmt.Errorf("gitplumb: refName must start with refs/: %q", refName)
	}
	if strings.Contains(refName, "..") || strings.Contains(refName, "@{") || strings.HasSuffix(refName, "/") || strings.HasSuffix(refName, ".lock") {
		return fmt.Errorf("gitplumb: invalid refName %q", refName)
	}
	for i := 0; i < len(refName); i++ {
		ch := refName[i]
		if ch <= 0x20 || ch == 0x7f || ch == '~' || ch == '^' || ch == ':' || ch == '?' || ch == '*' || ch == '[' || ch == '\\' {
			return fmt.Errorf("gitplumb: illegal character in refName %q", refName)
		}
	}
	return nil
}

type rawTreeEntry struct {
	mode    string
	objType string
	oid     string
	path    []byte
}

func parseLSTreeZ(data []byte) ([]rawTreeEntry, error) {
	if len(data) == 0 {
		return nil, nil
	}
	parts := bytes.Split(data, []byte{0})
	entries := make([]rawTreeEntry, 0, len(parts))
	for _, rec := range parts {
		if len(rec) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(rec, '\t')
		if tabIdx < 0 {
			return nil, fmt.Errorf("gitplumb: malformed ls-tree record (missing tab): %q", string(rec))
		}
		meta := strings.Fields(string(rec[:tabIdx]))
		if len(meta) != 3 {
			return nil, fmt.Errorf("gitplumb: malformed ls-tree metadata: %q", string(rec[:tabIdx]))
		}
		rawPath := make([]byte, len(rec[tabIdx+1:]))
		copy(rawPath, rec[tabIdx+1:])
		entries = append(entries, rawTreeEntry{
			mode:    meta[0],
			objType: meta[1],
			oid:     strings.ToLower(meta[2]),
			path:    rawPath,
		})
	}
	return entries, nil
}

type batchObject struct {
	oid     string
	objType string
	data    []byte
}

func (c *Client) catFileBatch(ctx context.Context, oids []string) (map[string]batchObject, error) {
	result := make(map[string]batchObject, len(oids))
	if len(oids) == 0 {
		return result, nil
	}
	seen := make(map[string]struct{}, len(oids))
	var stdin bytes.Buffer
	for _, oid := range oids {
		oid = strings.ToLower(oid)
		if !isValidHexOID(oid) {
			return nil, fmt.Errorf("gitplumb: invalid object OID for cat-file: %q", oid)
		}
		if _, ok := seen[oid]; ok {
			continue
		}
		seen[oid] = struct{}{}
		stdin.WriteString(oid)
		stdin.WriteByte('\n')
	}

	args := c.hardenedArgs(false, "cat-file", "--batch")
	cmd := exec.CommandContext(ctx, c.gitBin, args...)
	cmd.Env = c.hardenedEnv()
	cmd.Stdin = bytes.NewReader(stdin.Bytes())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("gitplumb: cat-file stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("gitplumb: start cat-file: %w", err)
	}

	reader := bufio.NewReader(stdoutPipe)
	var parseErr error
	for i := 0; i < len(seen); i++ {
		header, err := reader.ReadString('\n')
		if err != nil {
			parseErr = fmt.Errorf("gitplumb: cat-file read header: %w", err)
			break
		}
		header = strings.TrimSuffix(header, "\n")
		fields := strings.Fields(header)
		if len(fields) == 2 && fields[1] == "missing" {
			parseErr = fmt.Errorf("gitplumb: git object missing: %s", fields[0])
			break
		}
		if len(fields) != 3 {
			parseErr = fmt.Errorf("gitplumb: malformed cat-file header %q", header)
			break
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			parseErr = fmt.Errorf("gitplumb: invalid cat-file size in %q", header)
			break
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(reader, buf); err != nil {
			parseErr = fmt.Errorf("gitplumb: cat-file read body for %s: %w", fields[0], err)
			break
		}
		trail, err := reader.ReadByte()
		if err != nil || trail != '\n' {
			parseErr = fmt.Errorf("gitplumb: cat-file missing trailing newline for %s", fields[0])
			break
		}
		oid := strings.ToLower(fields[0])
		result[oid] = batchObject{
			oid:     oid,
			objType: fields[1],
			data:    buf,
		}
	}

	// Drain remainder so cmd.Wait doesn't block.
	_, _ = io.Copy(io.Discard, reader)
	waitErr := cmd.Wait()
	if parseErr != nil {
		return nil, parseErr
	}
	if waitErr != nil {
		return nil, fmt.Errorf("gitplumb: cat-file --batch: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return result, nil
}

func isLFSPointer(data []byte) bool {
	if len(data) == 0 || len(data) > 4096 {
		return false
	}
	s := string(data)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) < 2 || lines[0] != lfsHeaderLine {
		return false
	}
	for _, line := range lines[1:] {
		if strings.HasPrefix(line, "oid sha256:") {
			return true
		}
	}
	return false
}

func (c *Client) readTreeRaw(ctx context.Context, commitOID string) (resolvedCommit, treeOID string, rawEntries []rawTreeEntry, blobs map[string]batchObject, err error) {
	resolvedCommit, err = c.RevParse(ctx, commitOID+"^{commit}")
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("gitplumb: resolve commit %q: %w", commitOID, err)
	}
	treeOID, err = c.RevParse(ctx, resolvedCommit+"^{tree}")
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("gitplumb: resolve tree for %q: %w", resolvedCommit, err)
	}
	stdout, stderr, _, err := c.run(ctx, nil, false, "ls-tree", "-r", "-z", "--full-tree", treeOID)
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("gitplumb: ls-tree -r -z %s: %w: %s", treeOID, err, strings.TrimSpace(string(stderr)))
	}
	rawEntries, err = parseLSTreeZ(stdout)
	if err != nil {
		return "", "", nil, nil, err
	}
	sort.Slice(rawEntries, func(i, j int) bool {
		return bytes.Compare(rawEntries[i].path, rawEntries[j].path) < 0
	})
	for i := 1; i < len(rawEntries); i++ {
		if bytes.Equal(rawEntries[i-1].path, rawEntries[i].path) {
			return "", "", nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("duplicate tree entry path %q", string(rawEntries[i].path)), false, nil)
		}
	}
	blobOIDs := make([]string, 0, len(rawEntries))
	for _, ent := range rawEntries {
		if ent.objType == "blob" {
			blobOIDs = append(blobOIDs, ent.oid)
		}
	}
	blobs, err = c.catFileBatch(ctx, blobOIDs)
	if err != nil {
		return "", "", nil, nil, err
	}
	return resolvedCommit, treeOID, rawEntries, blobs, nil
}

func (c *Client) BuildSourceManifest(ctx context.Context, commitOID string, allowSubmodules, allowLFS bool) (*oath.SourceManifest, error) {
	// Immutable commit-OID memoization within a trusted Client instance eliminates duplicate
	// tree/blob reads across callers (e.g., cmd/oath/attest -> sandbox.AttestRun) without
	// trusting any caller-constructed SourceManifest (R2-P1-4).
	if isLowerHexCommitOID(commitOID) {
		key := manifestCacheKey{commitOID: commitOID, allowSubmodules: allowSubmodules, allowLFS: allowLFS}
		c.manifestMu.Lock()
		if cached, ok := c.manifestCache[key]; ok {
			cp := cloneSourceManifest(cached)
			c.manifestMu.Unlock()
			return cp, nil
		}
		c.manifestMu.Unlock()
	}

	resolvedCommit, treeOID, rawEntries, blobs, err := c.readTreeRaw(ctx, commitOID)
	if err != nil {
		return nil, err
	}
	if resolvedCommit != commitOID && isLowerHexCommitOID(resolvedCommit) {
		key := manifestCacheKey{commitOID: resolvedCommit, allowSubmodules: allowSubmodules, allowLFS: allowLFS}
		c.manifestMu.Lock()
		if cached, ok := c.manifestCache[key]; ok {
			cp := cloneSourceManifest(cached)
			c.manifestMu.Unlock()
			return cp, nil
		}
		c.manifestMu.Unlock()
	}
	entries := make([]oath.SourceManifestEntry, 0, len(rawEntries))
	for _, ent := range rawEntries {
		pathB64 := base64.StdEncoding.EncodeToString(ent.path)
		switch ent.mode {
		case "160000":
			if !allowSubmodules {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation,
					fmt.Sprintf("disallowed submodule entry %q (%s)", string(ent.path), ent.oid), false, nil)
			}
			entries = append(entries, oath.SourceManifestEntry{
				PathBase64:   pathB64,
				GitMode:      ent.mode,
				ObjectType:   ent.objType,
				SHA256:       sha256Hex([]byte(ent.oid)),
				SubmoduleOID: ent.oid,
			})
		case "120000":
			if ent.objType != "blob" {
				return nil, fmt.Errorf("gitplumb: symlink %q has unexpected object type %s", string(ent.path), ent.objType)
			}
			obj, ok := blobs[ent.oid]
			if !ok {
				return nil, fmt.Errorf("gitplumb: missing symlink blob %s for %q", ent.oid, string(ent.path))
			}
			// Hash raw symlink target bytes directly without dereferencing.
			entries = append(entries, oath.SourceManifestEntry{
				PathBase64: pathB64,
				GitMode:    ent.mode,
				ObjectType: ent.objType,
				SHA256:     sha256Hex(obj.data),
			})
		case "100644", "100755":
			if ent.objType != "blob" {
				return nil, fmt.Errorf("gitplumb: file %q has unexpected object type %s", string(ent.path), ent.objType)
			}
			obj, ok := blobs[ent.oid]
			if !ok {
				return nil, fmt.Errorf("gitplumb: missing blob %s for %q", ent.oid, string(ent.path))
			}
			lfs := isLFSPointer(obj.data)
			if lfs && !allowLFS {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
					fmt.Sprintf("disallowed Git LFS pointer %q", string(ent.path)), false, nil)
			}
			entries = append(entries, oath.SourceManifestEntry{
				PathBase64: pathB64,
				GitMode:    ent.mode,
				ObjectType: ent.objType,
				SHA256:     sha256Hex(obj.data),
				LFSPointer: lfs,
			})
		default:
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("unsupported git mode %s for %q", ent.mode, string(ent.path)), false, nil)
		}
	}

	manifest := &oath.SourceManifest{
		SchemaVersion: oath.SchemaVersionSourceManifest,
		CommitOID:     resolvedCommit,
		TreeOID:       treeOID,
		Entries:       entries,
	}
	digest, err := ComputeSourceManifestDigest(manifest)
	if err != nil {
		return nil, err
	}
	manifest.Digest = digest
	if isLowerHexCommitOID(resolvedCommit) {
		key := manifestCacheKey{commitOID: resolvedCommit, allowSubmodules: allowSubmodules, allowLFS: allowLFS}
		c.manifestMu.Lock()
		if c.manifestCache == nil {
			c.manifestCache = make(map[manifestCacheKey]*oath.SourceManifest)
		}
		c.manifestCache[key] = cloneSourceManifest(manifest)
		c.manifestMu.Unlock()
	}
	return manifest, nil
}

func isLowerHexCommitOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func cloneSourceManifest(m *oath.SourceManifest) *oath.SourceManifest {
	if m == nil {
		return nil
	}
	cp := *m
	if m.Entries != nil {
		cp.Entries = append([]oath.SourceManifestEntry(nil), m.Entries...)
	}
	return &cp
}

// ComputeSourceManifestDigest produces a deterministic SHA-256 over schema_version,
// commit_oid (R45: distinct commits with identical tree produce distinct digests),
// tree_oid, and entries sorted by raw path bytes.
func ComputeSourceManifestDigest(m *oath.SourceManifest) (string, error) {
	type canonicalEntry struct {
		PathBase64   string `json:"path_base64"`
		GitMode      string `json:"git_mode"`
		ObjectType   string `json:"object_type"`
		SHA256       string `json:"sha256"`
		SubmoduleOID string `json:"submodule_oid,omitempty"`
		LFSPointer   bool   `json:"lfs_pointer,omitempty"`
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
			PathBase64:   e.PathBase64,
			GitMode:      e.GitMode,
			ObjectType:   e.ObjectType,
			SHA256:       e.SHA256,
			SubmoduleOID: e.SubmoduleOID,
			LFSPointer:   e.LFSPointer,
		}
	}
	digest, err := receipt.SHA256Canonical(cm)
	if err != nil {
		return "", fmt.Errorf("gitplumb: canonical manifest digest: %w", err)
	}
	return digest, nil
}

// ComputeTreeContentDigest produces a commit-SHA-independent canonical SHA-256
// over schema_version, tree_oid, and canonical entries (omitting commit_oid).
// Used strictly for R44 persistent domain-failure identity so amending/rebasing
// a commit with identical tree & inputs cannot erase a genuine failure, while
// positive evidence remains bound to ComputeSourceManifestDigest (R45).
func ComputeTreeContentDigest(m *oath.SourceManifest) (string, error) {
	if m == nil {
		return "", fmt.Errorf("gitplumb: source manifest must not be nil")
	}
	type canonicalEntry struct {
		PathBase64   string `json:"path_base64"`
		GitMode      string `json:"git_mode"`
		ObjectType   string `json:"object_type"`
		SHA256       string `json:"sha256"`
		SubmoduleOID string `json:"submodule_oid,omitempty"`
		LFSPointer   bool   `json:"lfs_pointer,omitempty"`
	}
	type canonicalTreeContent struct {
		Entries       []canonicalEntry `json:"entries"`
		SchemaVersion string           `json:"schema_version"`
		TreeOID       string           `json:"tree_oid"`
	}
	ct := canonicalTreeContent{
		Entries:       make([]canonicalEntry, len(m.Entries)),
		SchemaVersion: m.SchemaVersion,
		TreeOID:       m.TreeOID,
	}
	for i, e := range m.Entries {
		ct.Entries[i] = canonicalEntry{
			PathBase64:   e.PathBase64,
			GitMode:      e.GitMode,
			ObjectType:   e.ObjectType,
			SHA256:       e.SHA256,
			SubmoduleOID: e.SubmoduleOID,
			LFSPointer:   e.LFSPointer,
		}
	}
	digest, err := receipt.SHA256Canonical(ct)
	if err != nil {
		return "", fmt.Errorf("gitplumb: canonical tree content digest: %w", err)
	}
	return digest, nil
}

func (c *Client) DiffTree(ctx context.Context, baseOID, candOID string) ([]oath.GitDiffEntry, error) {
	baseTree, err := c.RevParse(ctx, baseOID+"^{tree}")
	if err != nil {
		return nil, fmt.Errorf("gitplumb: resolve base tree %q: %w", baseOID, err)
	}
	candTree, err := c.RevParse(ctx, candOID+"^{tree}")
	if err != nil {
		return nil, fmt.Errorf("gitplumb: resolve candidate tree %q: %w", candOID, err)
	}
	if baseTree == candTree {
		return []oath.GitDiffEntry{}, nil
	}
	stdout, stderr, _, err := c.run(ctx, nil, false,
		"diff-tree", "-r", "-z", "-M", "-C", "--raw", "--full-index",
		"--no-ext-diff", "--no-textconv", "--no-color",
		baseTree, candTree,
	)
	if err != nil {
		return nil, fmt.Errorf("gitplumb: diff-tree %s %s: %w: %s", baseTree, candTree, err, strings.TrimSpace(string(stderr)))
	}
	entries, err := parseDiffTreeRawZ(stdout)
	if err != nil {
		return nil, err
	}
	symlinkOIDs := make([]string, 0)
	for _, e := range entries {
		if e.NewMode == "120000" && e.Status != "D" && isValidHexOID(e.NewOID) && !isZeroOID(e.NewOID) {
			symlinkOIDs = append(symlinkOIDs, e.NewOID)
		}
	}
	if len(symlinkOIDs) > 0 {
		objs, err := c.catFileBatch(ctx, symlinkOIDs)
		if err != nil {
			return nil, err
		}
		for i := range entries {
			if entries[i].NewMode == "120000" && entries[i].Status != "D" {
				if obj, ok := objs[entries[i].NewOID]; ok {
					entries[i].SymlinkTarget = string(obj.data)
				}
			}
		}
	}
	return entries, nil
}

func parseDiffTreeRawZ(data []byte) ([]oath.GitDiffEntry, error) {
	if len(data) == 0 {
		return []oath.GitDiffEntry{}, nil
	}
	tokens := bytes.Split(data, []byte{0})
	// Drop trailing empty token produced by final NUL.
	for len(tokens) > 0 && len(tokens[len(tokens)-1]) == 0 {
		tokens = tokens[:len(tokens)-1]
	}
	entries := make([]oath.GitDiffEntry, 0)
	for i := 0; i < len(tokens); {
		hdr := string(tokens[i])
		i++
		if !strings.HasPrefix(hdr, ":") {
			return nil, fmt.Errorf("gitplumb: malformed diff-tree header %q", hdr)
		}
		fields := strings.Fields(hdr[1:])
		if len(fields) != 5 {
			return nil, fmt.Errorf("gitplumb: malformed diff-tree metadata %q", hdr)
		}
		oldMode, newMode := fields[0], fields[1]
		oldOID, newOID := strings.ToLower(fields[2]), strings.ToLower(fields[3])
		rawStatus := fields[4]
		status := rawStatus[:1]

		var oldPath, newPath string
		switch status {
		case "R", "C":
			if i+1 >= len(tokens) {
				return nil, fmt.Errorf("gitplumb: truncated rename/copy paths for %s", hdr)
			}
			oldPath = string(tokens[i])
			newPath = string(tokens[i+1])
			i += 2
		default:
			if i >= len(tokens) {
				return nil, fmt.Errorf("gitplumb: truncated path for %s", hdr)
			}
			p := string(tokens[i])
			i++
			switch status {
			case "A":
				newPath = p
			case "D":
				oldPath = p
			default:
				oldPath = p
				newPath = p
			}
		}
		entries = append(entries, oath.GitDiffEntry{
			Status:  status,
			OldPath: oldPath,
			NewPath: newPath,
			OldMode: oldMode,
			NewMode: newMode,
			OldOID:  oldOID,
			NewOID:  newOID,
		})
	}
	return entries, nil
}

func (c *Client) MaterializeIsolatedCheckout(ctx context.Context, commitOID, destDir string) error {
	if strings.TrimSpace(destDir) == "" {
		return errors.New("gitplumb: destDir must not be empty")
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("gitplumb: abs destDir: %w", err)
	}
	info, statErr := os.Stat(absDest)
	if statErr == nil {
		if !info.IsDir() {
			return fmt.Errorf("gitplumb: destDir is not a directory: %s", absDest)
		}
		dirEntries, err := os.ReadDir(absDest)
		if err != nil {
			return fmt.Errorf("gitplumb: read destDir: %w", err)
		}
		if len(dirEntries) != 0 {
			return fmt.Errorf("gitplumb: refusing to materialize into non-empty destDir: %s", absDest)
		}
	} else if errors.Is(statErr, os.ErrNotExist) {
		if err := os.MkdirAll(absDest, 0o700); err != nil {
			return fmt.Errorf("gitplumb: create destDir: %w", err)
		}
	} else {
		return fmt.Errorf("gitplumb: stat destDir: %w", statErr)
	}

	resolvedDest, err := filepath.EvalSymlinks(absDest)
	if err != nil {
		return fmt.Errorf("gitplumb: resolve destDir: %w", err)
	}

	_, _, rawEntries, blobs, err := c.readTreeRaw(ctx, commitOID)
	if err != nil {
		return err
	}

	// Pre-flight validation across the entire tree BEFORE creating any files:
	// - reject submodules, LFS pointers, and unsupported modes
	// - reject escaping paths (.., /, \, drive letters, NUL, invalid UTF-8)
	// - reject case-folding, trailing dot/space, and Unicode NFC/NFD collisions
	// - reject file-vs-directory prefix collisions and symlink parents
	// - reject escaping and chained escaping symlink targets across the whole tree
	folded := make(map[string]string, len(rawEntries))
	dirSet := make(map[string]bool)
	fileSet := make(map[string]bool)
	symlinkSet := make(map[string]bool)
	symlinks := make(map[string]string)

	for _, ent := range rawEntries {
		relPath := string(ent.path)
		if isEscapingRelPath(relPath) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("escaping or invalid path in tree: %q", relPath), false, nil)
		}
		switch ent.mode {
		case "160000":
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonProhibitedControlMutation,
				fmt.Sprintf("cannot materialize submodule %q (%s)", relPath, ent.oid), false, nil)
		case "100644", "100755":
			fileSet[relPath] = true
			obj, ok := blobs[ent.oid]
			if !ok {
				return fmt.Errorf("gitplumb: missing blob %s for %q", ent.oid, relPath)
			}
			if isLFSPointer(obj.data) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
					fmt.Sprintf("cannot materialize disallowed Git LFS pointer %q", relPath), false, nil)
			}
		case "120000":
			symlinkSet[relPath] = true
			obj, ok := blobs[ent.oid]
			if !ok {
				return fmt.Errorf("gitplumb: missing symlink blob %s for %q", ent.oid, relPath)
			}
			tgt := string(obj.data)
			if isEscapingSymlinkTarget(relPath, tgt) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("escaping symlink %q -> %q", relPath, tgt), false, nil)
			}
			symlinks[relPath] = tgt
		default:
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("unsupported git mode %s for %q", ent.mode, relPath), false, nil)
		}

		// Track collision key for full path AND every parent directory segment.
		key := canonicalCollisionKey(relPath)
		if prev, exists := folded[key]; exists && prev != relPath {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("case/Unicode path collision between %q and %q", prev, relPath), false, nil)
		}
		folded[key] = relPath

		parts := strings.Split(relPath, "/")
		for i := 1; i < len(parts); i++ {
			parent := strings.Join(parts[:i], "/")
			dirSet[parent] = true
			pkey := canonicalCollisionKey(parent)
			if prev, exists := folded[pkey]; exists && prev != parent {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("case/Unicode directory collision between %q and %q", prev, parent), false, nil)
			}
			folded[pkey] = parent
		}
	}

	for d := range dirSet {
		if fileSet[d] || symlinkSet[d] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("file/symlink collides with directory %q", d), false, nil)
		}
	}

	if badPath, badTarget, detail, ok := validateSymlinkTree(symlinks); !ok {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("%s: %q -> %q", detail, badPath, badTarget), false, nil)
	}

	// Materialize regular files first, bypassing Git filters and .gitattributes.
	for _, ent := range rawEntries {
		if ent.mode != "100644" && ent.mode != "100755" {
			continue
		}
		relPath := string(ent.path)
		fullPath := filepath.Join(resolvedDest, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
			return fmt.Errorf("gitplumb: mkdir parent for %q: %w", relPath, err)
		}
		obj, ok := blobs[ent.oid]
		if !ok {
			return fmt.Errorf("gitplumb: missing blob %s for %q", ent.oid, relPath)
		}
		perm := os.FileMode(0o644)
		if ent.mode == "100755" {
			perm = 0o755
		}
		f, err := os.OpenFile(fullPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			return fmt.Errorf("gitplumb: create %q: %w", relPath, err)
		}
		if _, err := f.Write(obj.data); err != nil {
			_ = f.Close()
			return fmt.Errorf("gitplumb: write %q: %w", relPath, err)
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return fmt.Errorf("gitplumb: sync %q: %w", relPath, err)
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("gitplumb: close %q: %w", relPath, err)
		}
	}

	// Materialize validated internal symlinks after all directories and files exist.
	createdLinks := make([]struct {
		relPath  string
		fullPath string
		target   string
	}, 0, len(symlinks))
	for _, ent := range rawEntries {
		if ent.mode != "120000" {
			continue
		}
		relPath := string(ent.path)
		fullPath := filepath.Join(resolvedDest, filepath.FromSlash(relPath))
		parentDir := filepath.Dir(fullPath)
		if err := os.MkdirAll(parentDir, 0o755); err != nil {
			return fmt.Errorf("gitplumb: mkdir parent for symlink %q: %w", relPath, err)
		}
		resolvedParent, err := filepath.EvalSymlinks(parentDir)
		if err != nil || !isPathWithinRoot(resolvedDest, resolvedParent) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("symlink parent escapes checkout root: %q", relPath), false, err)
		}
		obj := blobs[ent.oid]
		tgt := string(obj.data)
		if err := os.Symlink(tgt, fullPath); err != nil {
			return fmt.Errorf("gitplumb: symlink %q: %w", relPath, err)
		}
		createdLinks = append(createdLinks, struct {
			relPath  string
			fullPath string
			target   string
		}{relPath: relPath, fullPath: fullPath, target: tgt})
	}

	// Post-write filesystem verification via EvalSymlinks against resolvedDest.
	for _, lnk := range createdLinks {
		resolved, err := filepath.EvalSymlinks(lnk.fullPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Allow dangling internal symlinks already proven safe by validateSymlinkTree.
				continue
			}
			_ = os.Remove(lnk.fullPath)
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("symlink resolution failed for %q -> %q: %v", lnk.relPath, lnk.target, err), false, err)
		}
		if !isPathWithinRoot(resolvedDest, resolved) {
			_ = os.Remove(lnk.fullPath)
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("symlink escapes checkout root after materialization: %q -> %q (resolved %q)", lnk.relPath, lnk.target, resolved), false, nil)
		}
	}
	return nil
}

func isPathWithinRoot(root, candidate string) bool {
	if candidate == root {
		return true
	}
	sep := string(os.PathSeparator)
	prefix := root
	if !strings.HasSuffix(prefix, sep) {
		prefix += sep
	}
	return strings.HasPrefix(candidate, prefix)
}

func (c *Client) ProbeCapabilities(ctx context.Context, targetRef string) (*oath.CapabilityProbe, error) {
	probe := &oath.CapabilityProbe{
		TargetRef:             targetRef,
		RecommendedMode:       oath.ModeObserve,
		SoleParentEnforceable: false,
	}

	ver, err := c.Version(ctx)
	if err != nil {
		probe.Blockers = append(probe.Blockers, fmt.Sprintf("git version check failed: %v", err))
		return probe, nil
	}
	probe.GitVersion = ver
	probe.GitMeetsMinimum = meetsMinGitVersion(ver)
	if !probe.GitMeetsMinimum {
		probe.Blockers = append(probe.Blockers, fmt.Sprintf("git version %s is below minimum 2.38", ver))
	}

	// Probe merge-tree --write-tree support (git -h exits 129, which is normal).
	mtOut, mtErr, _, _ := c.run(ctx, nil, false, "merge-tree", "-h")
	if strings.Contains(string(mtOut)+string(mtErr), "--write-tree") {
		probe.SupportsMergeTree = true
	} else {
		probe.Blockers = append(probe.Blockers, "git merge-tree --write-tree not supported")
	}

	// Probe push --atomic support (Git help prints "--[no-]atomic" or "--atomic").
	pushOut, pushErr, _, _ := c.run(ctx, nil, false, "push", "-h")
	pushHelp := string(pushOut) + string(pushErr)
	if strings.Contains(pushHelp, "--atomic") || strings.Contains(pushHelp, "--[no-]atomic") {
		probe.SupportsAtomicPush = true
	} else {
		probe.Blockers = append(probe.Blockers, "git push --atomic not supported")
	}

	if targetRef != "" {
		if baseOID, err := c.RevParse(ctx, targetRef); err == nil {
			probe.BaseCommit = baseOID
		} else {
			probe.Blockers = append(probe.Blockers, fmt.Sprintf("target ref %q could not be resolved", targetRef))
		}
	}

	// Inspect remotes and branch refs for potential competing write paths.
	remOut, _, _, remErr := c.run(ctx, nil, false, "remote")
	if remErr == nil {
		for _, rem := range strings.Fields(string(remOut)) {
			probe.CompetingWritePaths = append(probe.CompetingWritePaths, "remote:"+rem)
		}
	}

	refsOut, _, _, refsErr := c.run(ctx, nil, false, "for-each-ref", "--format=%(refname)", "refs/heads/")
	if refsErr == nil {
		lines := strings.Split(strings.TrimSpace(string(refsOut)), "\n")
		for _, line := range lines {
			ref := strings.TrimSpace(line)
			if ref == "" {
				continue
			}
			// Report direct branch refs outside _oath/ ledger as inspectable write surfaces.
			if ref == targetRef {
				probe.CompetingWritePaths = append(probe.CompetingWritePaths, "direct_ref:"+ref)
			}
		}
	}

	// Honest B1 boundary (R49): a local Git probe alone cannot verify forge-level
	// blocking of competing write paths (direct pushes, rewinds, delete/recreate)
	// or server-side sole-parent enforcement.
	probe.Blockers = append(probe.Blockers,
		"competing write paths and sole-parent enforcement cannot be proven from local git plumbing alone; keeping ModeObserve (B1)")

	return probe, nil
}
