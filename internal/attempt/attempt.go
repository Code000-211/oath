// Package attempt implements local working-tree checkpoints using a private
// GIT_INDEX_FILE seeded from a base commit, NUL-safe raw byte hashing, symlink
// target hashing, concurrent-edit detection, and an optional cleanly rebuildable
// derived local index (R61, SPEC §8).
package attempt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// SchemaVersionAttempt identifies canonical checkpoint commit metadata.
	SchemaVersionAttempt = "oath.attempt/v1"
	// AttemptRefPrefix is the local Git ref namespace pinning checkpoints.
	AttemptRefPrefix = "refs/oath/attempts/"
	maxWorkspaceLen  = 128
)

// ErrConcurrentEdit indicates that one or more captured paths changed while
// snapshotting the working tree; such a checkpoint is provisional and must not
// be trusted as a clean snapshot.
var ErrConcurrentEdit = errors.New("attempt: concurrent working-tree edit detected during capture")

// EntryRecord describes a single captured path inside a checkpoint metadata blob.
type EntryRecord struct {
	Path          string `json:"path"`
	Kind          string `json:"kind"` // "file", "exec", "symlink", "deleted"
	GitMode       string `json:"git_mode"`
	BlobOID       string `json:"blob_oid,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	StagedOnly    bool   `json:"staged_only,omitempty"`
}

// CheckpointRecord holds the complete immutable metadata for a local checkpoint.
type CheckpointRecord struct {
	SchemaVersion  string        `json:"schema_version"`
	Workspace      string        `json:"workspace"`
	BaseOID        string        `json:"base_oid"`
	TreeOID        string        `json:"tree_oid"`
	CommitOID      string        `json:"commit_oid,omitempty"`
	RefName        string        `json:"ref_name,omitempty"`
	Provisional    bool          `json:"provisional"`
	ConcurrentEdit bool          `json:"concurrent_edit"`
	ChangedPaths   []string      `json:"changed_paths,omitempty"`
	Entries        []EntryRecord `json:"entries,omitempty"`
	DeletedPaths   []string      `json:"deleted_paths,omitempty"`
	MetadataDigest string        `json:"metadata_digest,omitempty"`
	CapturedAt     time.Time     `json:"captured_at"`
	IndexContended bool          `json:"index_contended,omitempty"`
}

// CaptureOptions tunes snapshot capture behavior.
type CaptureOptions struct {
	IncludeUntracked bool
	IncludeStaged    bool
	KeepProvisional  bool
	Now              time.Time
	// preVerifyHook runs strictly between reading/hashing files and post-capture
	// verification; used by tests to deterministically inject concurrent edits.
	preVerifyHook func()
}

// DefaultCaptureOptions returns safe default capture options.
func DefaultCaptureOptions() CaptureOptions {
	return CaptureOptions{
		IncludeUntracked: true,
		IncludeStaged:    true,
		KeepProvisional:  false,
	}
}

// CheckpointManager creates and queries local checkpoints pinned under
// refs/oath/attempts/<workspace>/<oid> without mutating the repository's real
// .git/index.
type CheckpointManager struct {
	repoRoot string
	gitBin   string
	pathEnv  string
	git      *gitplumb.Client
	index    *DerivedIndex
}

// NewCheckpointManager creates a manager bound to repoRoot with an optional
// DerivedIndex (may be nil).
func NewCheckpointManager(repoRoot string, index *DerivedIndex) (*CheckpointManager, error) {
	if strings.TrimSpace(repoRoot) == "" {
		return nil, errors.New("attempt: repoRoot must not be empty")
	}
	abs, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("attempt: abs repoRoot: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("attempt: eval symlinks repoRoot: %w", err)
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("attempt: repoRoot is not a directory: %s", resolved)
	}
	gc, err := gitplumb.New(resolved)
	if err != nil {
		return nil, err
	}
	pathEnv := sanitizePATH(os.Getenv("PATH"))
	gitBin, err := lookPathClean("git", pathEnv)
	if err != nil {
		return nil, fmt.Errorf("attempt: git binary not found: %w", err)
	}
	return &CheckpointManager{
		repoRoot: resolved,
		gitBin:   gitBin,
		pathEnv:  pathEnv,
		git:      gc,
		index:    index,
	}, nil
}

// RepoRoot returns the resolved repository root.
func (m *CheckpointManager) RepoRoot() string {
	return m.repoRoot
}

// DerivedIndex returns the optional attached derived index (may be nil).
func (m *CheckpointManager) DerivedIndex() *DerivedIndex {
	return m.index
}

// RunWithIndexClosed ensures the optional derived index holds no open file
// descriptor or lock before executing fn (e.g., an external verifier).
func (m *CheckpointManager) RunWithIndexClosed(ctx context.Context, fn func() error) error {
	if fn == nil {
		return errors.New("attempt: verifier callback must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m.index != nil {
		if err := m.index.Close(); err != nil {
			return fmt.Errorf("attempt: close derived index before verifier: %w", err)
		}
	}
	return fn()
}

type pathFingerprint struct {
	exists     bool
	kind       string // "file", "exec", "symlink", "deleted"
	mode       fs.FileMode
	size       int64
	modTimeNS  int64
	dev        uint64
	ino        uint64
	ctimeNS    int64
	sha256Hex  string
	rawContent []byte
}

func (a pathFingerprint) equalStable(b pathFingerprint) bool {
	if a.exists != b.exists || a.kind != b.kind {
		return false
	}
	if !a.exists {
		return true
	}
	return a.mode == b.mode &&
		a.size == b.size &&
		a.modTimeNS == b.modTimeNS &&
		a.dev == b.dev &&
		a.ino == b.ino &&
		a.ctimeNS == b.ctimeNS &&
		a.sha256Hex == b.sha256Hex
}

type baseTreeEntry struct {
	mode string
	oid  string
}

type stagedIndexEntry struct {
	mode string
	oid  string
}

// Capture snapshots the repository working tree (plus optional staged-only edits)
// relative to baseOID using a private temporary GIT_INDEX_FILE seeded via
// `git read-tree <baseOID>`. The repository's real .git/index is never modified.
func (m *CheckpointManager) Capture(ctx context.Context, workspace, baseOID string, opts CaptureOptions) (*CheckpointRecord, error) {
	if err := validateWorkspaceName(workspace); err != nil {
		return nil, err
	}
	resolvedBase, err := m.git.RevParse(ctx, baseOID)
	if err != nil {
		return nil, fmt.Errorf("attempt: resolve baseOID: %w", err)
	}
	if opts.Now.IsZero() {
		opts.Now = time.Now().UTC()
	}

	// Read base tree entries (read-only, NUL-safe).
	baseEntries, err := m.readBaseTreeEntries(ctx, resolvedBase)
	if err != nil {
		return nil, err
	}

	// Optionally inspect real .git/index read-only for staged-only edits.
	var stagedMap map[string]stagedIndexEntry
	if opts.IncludeStaged {
		stagedMap, err = m.readRealIndexStaged(ctx)
		if err != nil {
			return nil, err
		}
	}

	// Enumerate candidate paths: all base tree paths + working tree paths (if IncludeUntracked)
	// + staged paths (if IncludeStaged).
	pathSet := make(map[string]struct{}, len(baseEntries))
	for p := range baseEntries {
		pathSet[p] = struct{}{}
	}
	for p := range stagedMap {
		pathSet[p] = struct{}{}
	}
	if opts.IncludeUntracked {
		wtPaths, err := m.walkWorkingTree()
		if err != nil {
			return nil, err
		}
		for _, p := range wtPaths {
			pathSet[p] = struct{}{}
		}
	}

	allPaths := make([]string, 0, len(pathSet))
	for p := range pathSet {
		allPaths = append(allPaths, p)
	}
	sort.Strings(allPaths)

	// Pre-capture fingerprint & raw byte read for every path.
	pre := make(map[string]pathFingerprint, len(allPaths))
	for _, rel := range allPaths {
		fp, err := m.fingerprintPath(rel)
		if err != nil {
			return nil, err
		}
		pre[rel] = fp
	}

	// Seed a private temp GIT_INDEX_FILE outside the repository.
	tmpDir, err := os.MkdirTemp("", "oath-attempt-idx-*")
	if err != nil {
		return nil, fmt.Errorf("attempt: create temp index dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpIndexPath := filepath.Join(tmpDir, "index")

	if _, stderr, _, err := m.runGit(ctx, tmpIndexPath, nil, nil, "read-tree", resolvedBase); err != nil {
		return nil, fmt.Errorf("attempt: read-tree %s: %w: %s", resolvedBase, err, strings.TrimSpace(string(stderr)))
	}

	var (
		entries      []EntryRecord
		deletedPaths []string
		indexInfo    bytes.Buffer
		removeList   bytes.Buffer
	)

	for _, rel := range allPaths {
		fp := pre[rel]
		baseEntry, inBase := baseEntries[rel]
		stagedEntry, inStaged := stagedMap[rel]

		// Handle genuine staged-only edits (index differs from base while working
		// tree still matches base bytes/mode) AND staged-only new files removed
		// from the working tree.
		if opts.IncludeStaged && !inBase && inStaged && !fp.exists {
			stagedDigest, err := m.blobSHA256(ctx, stagedEntry.oid)
			if err != nil {
				return nil, err
			}
			kind := modeToKind(stagedEntry.mode)
			fmt.Fprintf(&indexInfo, "%s blob %s\t%s\x00", stagedEntry.mode, stagedEntry.oid, rel)
			entries = append(entries, EntryRecord{
				Path:          rel,
				Kind:          kind,
				GitMode:       stagedEntry.mode,
				BlobOID:       stagedEntry.oid,
				ContentSHA256: stagedDigest,
				StagedOnly:    true,
			})
			continue
		}
		if opts.IncludeStaged && inBase && fp.exists {
			wtMatchesBase := m.workingTreeMatchesBase(ctx, fp, baseEntry)
			if wtMatchesBase {
				if !inStaged {
					// Staged deletion (`git rm --cached`) while file remains on disk.
					removeList.WriteString(rel)
					removeList.WriteByte(0)
					deletedPaths = append(deletedPaths, rel)
					entries = append(entries, EntryRecord{
						Path:       rel,
						Kind:       "deleted",
						GitMode:    "000000",
						StagedOnly: true,
					})
					continue
				}
				if stagedEntry.oid != baseEntry.oid || stagedEntry.mode != baseEntry.mode {
					stagedDigest, err := m.blobSHA256(ctx, stagedEntry.oid)
					if err != nil {
						return nil, err
					}
					kind := modeToKind(stagedEntry.mode)
					fmt.Fprintf(&indexInfo, "%s blob %s\t%s\x00", stagedEntry.mode, stagedEntry.oid, rel)
					entries = append(entries, EntryRecord{
						Path:          rel,
						Kind:          kind,
						GitMode:       stagedEntry.mode,
						BlobOID:       stagedEntry.oid,
						ContentSHA256: stagedDigest,
						StagedOnly:    true,
					})
					continue
				}
			}
		}

		if !fp.exists {
			if inBase {
				removeList.WriteString(rel)
				removeList.WriteByte(0)
				deletedPaths = append(deletedPaths, rel)
				entries = append(entries, EntryRecord{
					Path:    rel,
					Kind:    "deleted",
					GitMode: "000000",
				})
			}
			continue
		}

		gitMode := kindToMode(fp.kind)
		blobOID, err := m.hashBlobNoFilters(ctx, tmpIndexPath, fp.rawContent)
		if err != nil {
			return nil, fmt.Errorf("attempt: hash-object %q: %w", rel, err)
		}
		fmt.Fprintf(&indexInfo, "%s blob %s\t%s\x00", gitMode, blobOID, rel)
		entries = append(entries, EntryRecord{
			Path:          rel,
			Kind:          fp.kind,
			GitMode:       gitMode,
			BlobOID:       blobOID,
			ContentSHA256: fp.sha256Hex,
		})
	}

	if removeList.Len() > 0 {
		if _, stderr, _, err := m.runGit(ctx, tmpIndexPath, removeList.Bytes(), nil, "update-index", "--force-remove", "-z", "--stdin"); err != nil {
			return nil, fmt.Errorf("attempt: update-index remove: %w: %s", err, strings.TrimSpace(string(stderr)))
		}
	}
	if indexInfo.Len() > 0 {
		if _, stderr, _, err := m.runGit(ctx, tmpIndexPath, indexInfo.Bytes(), nil, "update-index", "-z", "--index-info"); err != nil {
			return nil, fmt.Errorf("attempt: update-index index-info: %w: %s", err, strings.TrimSpace(string(stderr)))
		}
	}

	// Deterministic hook for concurrent-edit regression tests.
	if opts.preVerifyHook != nil {
		opts.preVerifyHook()
	}

	// Post-capture fingerprint verification (concurrent-edit detection).
	postSet := make(map[string]struct{}, len(allPaths))
	for _, p := range allPaths {
		postSet[p] = struct{}{}
	}
	if opts.IncludeUntracked {
		wtNow, err := m.walkWorkingTree()
		if err != nil {
			return nil, err
		}
		for _, p := range wtNow {
			postSet[p] = struct{}{}
		}
	}
	checkPaths := make([]string, 0, len(postSet))
	for p := range postSet {
		checkPaths = append(checkPaths, p)
	}
	sort.Strings(checkPaths)

	var changedPaths []string
	for _, rel := range checkPaths {
		after, err := m.fingerprintPath(rel)
		if err != nil {
			return nil, err
		}
		before, existed := pre[rel]
		if !existed {
			if after.exists {
				changedPaths = append(changedPaths, rel)
			}
			continue
		}
		if !before.equalStable(after) {
			changedPaths = append(changedPaths, rel)
		}
	}

	concurrent := len(changedPaths) > 0
	if concurrent && !opts.KeepProvisional {
		rec := &CheckpointRecord{
			SchemaVersion:  SchemaVersionAttempt,
			Workspace:      workspace,
			BaseOID:        resolvedBase,
			Provisional:    true,
			ConcurrentEdit: true,
			ChangedPaths:   changedPaths,
			CapturedAt:     opts.Now.UTC(),
		}
		return rec, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			fmt.Sprintf("concurrent edit detected on %d path(s)", len(changedPaths)),
			true,
			ErrConcurrentEdit,
		)
	}

	// Write tree from private index.
	treeOut, stderr, _, err := m.runGit(ctx, tmpIndexPath, nil, nil, "write-tree")
	if err != nil {
		return nil, fmt.Errorf("attempt: write-tree: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	treeOID := strings.TrimSpace(string(treeOut))

	rec := &CheckpointRecord{
		SchemaVersion:  SchemaVersionAttempt,
		Workspace:      workspace,
		BaseOID:        resolvedBase,
		TreeOID:        treeOID,
		Provisional:    concurrent,
		ConcurrentEdit: concurrent,
		ChangedPaths:   changedPaths,
		Entries:        entries,
		DeletedPaths:   deletedPaths,
		CapturedAt:     opts.Now.UTC(),
	}
	metaDigest, err := receipt.SHA256Canonical(rec)
	if err != nil {
		return nil, fmt.Errorf("attempt: canonical metadata digest: %w", err)
	}
	rec.MetadataDigest = metaDigest

	metaJSON, err := receipt.CanonicalizeJSON(mustMarshalRecord(rec))
	if err != nil {
		return nil, fmt.Errorf("attempt: canonicalize metadata json: %w", err)
	}

	msg := fmt.Sprintf("oath-checkpoint %s\n\n%s\n", workspace, string(metaJSON))
	commitEnv := []string{
		"GIT_AUTHOR_NAME=oath-attempt",
		"GIT_AUTHOR_EMAIL=oath@local",
		"GIT_AUTHOR_DATE=" + opts.Now.UTC().Format(time.RFC3339),
		"GIT_COMMITTER_NAME=oath-attempt",
		"GIT_COMMITTER_EMAIL=oath@local",
		"GIT_COMMITTER_DATE=" + opts.Now.UTC().Format(time.RFC3339),
	}
	commitOut, stderr, _, err := m.runGit(ctx, tmpIndexPath, []byte(msg), commitEnv, "commit-tree", treeOID, "-p", resolvedBase)
	if err != nil {
		return nil, fmt.Errorf("attempt: commit-tree: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	commitOID := strings.TrimSpace(string(commitOut))
	refName := AttemptRefPrefix + workspace + "/" + commitOID

	// Make checkpoint ref pinning idempotent when the ref already equals commitOID.
	if curOID, revErr := m.git.RevParse(ctx, refName); revErr == nil && curOID == commitOID {
		// Already pinned to this exact immutable commit OID.
	} else if err := m.git.ConditionalUpdateRef(ctx, refName, commitOID, ""); err != nil {
		return nil, fmt.Errorf("attempt: pin ref %s: %w", refName, err)
	}

	rec.CommitOID = commitOID
	rec.RefName = refName

	// Best-effort derived index write with strict bounded timeout; contention
	// never blocks capture or loses Git-ref evidence.
	if m.index != nil {
		if err := m.index.Put(*rec); err != nil {
			if errors.Is(err, ErrIndexContention) {
				rec.IndexContended = true
			} else {
				return rec, fmt.Errorf("attempt: update derived index: %w", err)
			}
		}
	}

	if concurrent {
		return rec, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			fmt.Sprintf("provisional checkpoint captured with concurrent edits on %d path(s)", len(changedPaths)),
			true,
			ErrConcurrentEdit,
		)
	}
	return rec, nil
}

// ListFromRefs reconstructs all checkpoint records directly from local Git
// refs under refs/oath/attempts/ (filtered by workspace if non-empty).
func (m *CheckpointManager) ListFromRefs(ctx context.Context, workspace string) ([]CheckpointRecord, error) {
	prefix := AttemptRefPrefix
	if workspace != "" {
		if err := validateWorkspaceName(workspace); err != nil {
			return nil, err
		}
		prefix = AttemptRefPrefix + workspace + "/"
	}
	out, stderr, _, err := m.runGit(ctx, "", nil, nil, "for-each-ref", "--format=%(refname)%00%(objectname)", prefix)
	if err != nil {
		return nil, fmt.Errorf("attempt: for-each-ref %s: %w: %s", prefix, err, strings.TrimSpace(string(stderr)))
	}
	if len(out) == 0 {
		return nil, nil
	}
	lines := bytes.Split(out, []byte{'\n'})
	records := make([]CheckpointRecord, 0, len(lines))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		parts := bytes.SplitN(line, []byte{0}, 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("attempt: malformed for-each-ref line %q", string(line))
		}
		refName := string(parts[0])
		commitOID := strings.TrimSpace(string(parts[1]))
		rec, err := m.readCheckpointCommit(ctx, refName, commitOID)
		if err != nil {
			return nil, err
		}
		records = append(records, *rec)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Workspace != records[j].Workspace {
			return records[i].Workspace < records[j].Workspace
		}
		return records[i].CommitOID < records[j].CommitOID
	})
	return records, nil
}

// RebuildIndex cleanly rebuilds the attached derived index entirely from Git refs.
func (m *CheckpointManager) RebuildIndex(ctx context.Context) (int, error) {
	if m.index == nil {
		return 0, errors.New("attempt: no derived index configured")
	}
	return m.index.RebuildFromRefs(ctx, m)
}

func (m *CheckpointManager) readCheckpointCommit(ctx context.Context, refName, commitOID string) (*CheckpointRecord, error) {
	body, stderr, _, err := m.runGit(ctx, "", nil, nil, "show", "-s", "--format=%B", commitOID)
	if err != nil {
		return nil, fmt.Errorf("attempt: read commit %s: %w: %s", commitOID, err, strings.TrimSpace(string(stderr)))
	}
	idx := bytes.Index(body, []byte("\n\n"))
	if idx < 0 {
		return nil, fmt.Errorf("attempt: commit %s missing metadata payload", commitOID)
	}
	metaRaw := bytes.TrimSpace(body[idx+2:])
	var rec CheckpointRecord
	if err := receipt.DecodeStrictJSON(metaRaw, &rec); err != nil {
		return nil, fmt.Errorf("attempt: decode metadata for %s: %w", commitOID, err)
	}
	if rec.SchemaVersion != SchemaVersionAttempt {
		return nil, fmt.Errorf("attempt: commit %s unsupported schema %q", commitOID, rec.SchemaVersion)
	}
	if err := validateWorkspaceName(rec.Workspace); err != nil {
		return nil, fmt.Errorf("attempt: commit %s invalid workspace: %w", commitOID, err)
	}
	expectedRef := AttemptRefPrefix + rec.Workspace + "/" + commitOID
	if refName != expectedRef {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("attempt: commit %s workspace %q does not match ref %q", commitOID, rec.Workspace, refName),
			false,
			nil,
		)
	}
	if rec.MetadataDigest == "" {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("attempt: commit %s missing metadata_digest", commitOID),
			false,
			nil,
		)
	}
	checkCopy := rec
	checkCopy.CommitOID = ""
	checkCopy.RefName = ""
	checkCopy.MetadataDigest = ""
	checkCopy.IndexContended = false
	computedDigest, err := receipt.SHA256Canonical(&checkCopy)
	if err != nil {
		return nil, fmt.Errorf("attempt: compute metadata_digest for %s: %w", commitOID, err)
	}
	if computedDigest != rec.MetadataDigest {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("attempt: commit %s metadata_digest mismatch: got %s want %s", commitOID, rec.MetadataDigest, computedDigest),
			false,
			nil,
		)
	}
	actualTree, err := m.git.CommitTree(ctx, commitOID)
	if err != nil {
		return nil, fmt.Errorf("attempt: verify commit tree for %s: %w", commitOID, err)
	}
	if actualTree != rec.TreeOID {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("attempt: commit %s tree mismatch: git=%s metadata=%s", commitOID, actualTree, rec.TreeOID),
			false,
			nil,
		)
	}
	parents, err := m.git.CommitParents(ctx, commitOID)
	if err != nil {
		return nil, fmt.Errorf("attempt: verify commit parents for %s: %w", commitOID, err)
	}
	if len(parents) != 1 || parents[0] != rec.BaseOID {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("attempt: commit %s parent mismatch: git=%v metadata=%s", commitOID, parents, rec.BaseOID),
			false,
			nil,
		)
	}
	rec.CommitOID = commitOID
	rec.RefName = refName
	return &rec, nil
}

func (m *CheckpointManager) readBaseTreeEntries(ctx context.Context, baseOID string) (map[string]baseTreeEntry, error) {
	out, stderr, _, err := m.runGit(ctx, "", nil, nil, "ls-tree", "-r", "-z", baseOID)
	if err != nil {
		return nil, fmt.Errorf("attempt: ls-tree %s: %w: %s", baseOID, err, strings.TrimSpace(string(stderr)))
	}
	res := make(map[string]baseTreeEntry)
	for _, chunk := range bytes.Split(out, []byte{0}) {
		if len(chunk) == 0 {
			continue
		}
		tab := bytes.IndexByte(chunk, '\t')
		if tab < 0 {
			return nil, fmt.Errorf("attempt: malformed ls-tree entry %q", string(chunk))
		}
		header := strings.Fields(string(chunk[:tab]))
		if len(header) != 3 {
			return nil, fmt.Errorf("attempt: malformed ls-tree header %q", string(chunk[:tab]))
		}
		if header[1] != "blob" {
			continue
		}
		res[string(chunk[tab+1:])] = baseTreeEntry{
			mode: header[0],
			oid:  header[2],
		}
	}
	return res, nil
}

func (m *CheckpointManager) readRealIndexStaged(ctx context.Context) (map[string]stagedIndexEntry, error) {
	// Strictly read-only inspection (GIT_OPTIONAL_LOCKS=0); never mutates .git/index.
	out, stderr, _, err := m.runGit(ctx, "", nil, nil, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, fmt.Errorf("attempt: ls-files --stage: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	res := make(map[string]stagedIndexEntry)
	for _, chunk := range bytes.Split(out, []byte{0}) {
		if len(chunk) == 0 {
			continue
		}
		tab := bytes.IndexByte(chunk, '\t')
		if tab < 0 {
			return nil, fmt.Errorf("attempt: malformed ls-files entry %q", string(chunk))
		}
		fields := strings.Fields(string(chunk[:tab]))
		if len(fields) != 3 {
			return nil, fmt.Errorf("attempt: malformed ls-files header %q", string(chunk[:tab]))
		}
		// Keep stage 0 only.
		if fields[2] == "0" {
			res[string(chunk[tab+1:])] = stagedIndexEntry{
				mode: fields[0],
				oid:  fields[1],
			}
		}
	}
	return res, nil
}

func (m *CheckpointManager) workingTreeMatchesBase(ctx context.Context, fp pathFingerprint, base baseTreeEntry) bool {
	if kindToMode(fp.kind) != base.mode {
		return false
	}
	baseBlob, stderr, _, err := m.runGit(ctx, "", nil, nil, "cat-file", "blob", base.oid)
	if err != nil {
		_ = stderr
		return false
	}
	sum := sha256.Sum256(baseBlob)
	return hex.EncodeToString(sum[:]) == fp.sha256Hex
}

func (m *CheckpointManager) blobSHA256(ctx context.Context, oid string) (string, error) {
	data, stderr, _, err := m.runGit(ctx, "", nil, nil, "cat-file", "blob", oid)
	if err != nil {
		return "", fmt.Errorf("attempt: cat-file blob %s: %w: %s", oid, err, strings.TrimSpace(string(stderr)))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func (m *CheckpointManager) hashBlobNoFilters(ctx context.Context, tmpIndexPath string, raw []byte) (string, error) {
	out, stderr, _, err := m.runGit(ctx, tmpIndexPath, raw, nil, "hash-object", "-w", "--no-filters", "--stdin")
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(stderr)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (m *CheckpointManager) walkWorkingTree() ([]string, error) {
	var paths []string
	err := filepath.WalkDir(m.repoRoot, func(fullPath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if fullPath == m.repoRoot {
			return nil
		}
		rel, err := filepath.Rel(m.repoRoot, fullPath)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		skipGit := d.Name() == ".git"
		if !skipGit {
			for _, seg := range strings.Split(rel, "/") {
				if seg == ".git" {
					skipGit = true
					break
				}
			}
		}
		if skipGit {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		paths = append(paths, rel)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("attempt: walk working tree: %w", err)
	}
	sort.Strings(paths)
	return paths, nil
}

func (m *CheckpointManager) fingerprintPath(rel string) (pathFingerprint, error) {
	fullPath := filepath.Join(m.repoRoot, filepath.FromSlash(rel))
	info, err := os.Lstat(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pathFingerprint{exists: false, kind: "deleted"}, nil
		}
		return pathFingerprint{}, fmt.Errorf("attempt: lstat %q: %w", rel, err)
	}
	fp := pathFingerprint{
		exists:    true,
		mode:      info.Mode(),
		size:      info.Size(),
		modTimeNS: info.ModTime().UnixNano(),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		fp.dev = uint64(st.Dev)
		fp.ino = uint64(st.Ino)
		fp.ctimeNS = st.Ctim.Nano()
	}

	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(fullPath)
		if err != nil {
			return pathFingerprint{}, fmt.Errorf("attempt: readlink %q: %w", rel, err)
		}
		raw := []byte(target)
		sum := sha256.Sum256(raw)
		fp.kind = "symlink"
		fp.rawContent = raw
		fp.sha256Hex = hex.EncodeToString(sum[:])
		return fp, nil
	}
	if !info.Mode().IsRegular() {
		return pathFingerprint{exists: false, kind: "deleted"}, nil
	}
	f, err := os.Open(fullPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pathFingerprint{exists: false, kind: "deleted"}, nil
		}
		return pathFingerprint{}, fmt.Errorf("attempt: open %q: %w", rel, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return pathFingerprint{}, fmt.Errorf("attempt: read %q: %w", rel, err)
	}
	sum := sha256.Sum256(raw)
	if info.Mode()&0o111 != 0 {
		fp.kind = "exec"
	} else {
		fp.kind = "file"
	}
	fp.rawContent = raw
	fp.sha256Hex = hex.EncodeToString(sum[:])
	return fp, nil
}

func (m *CheckpointManager) runGit(ctx context.Context, indexFile string, stdin []byte, extraEnv []string, subArgs ...string) ([]byte, []byte, int, error) {
	args := []string{
		"-C", m.repoRoot,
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
		"-c", "gpg.program=/dev/null",
		"-c", "advice.detachedHead=false",
		"-c", "protocol.file.allow=never",
		"-c", "safe.bareRepository=all",
		"-c", "safe.directory=" + m.repoRoot,
	}
	args = append(args, subArgs...)
	cmd := exec.CommandContext(ctx, m.gitBin, args...)
	env := []string{
		"PATH=" + m.pathEnv,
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
	if indexFile != "" {
		env = append(env, "GIT_INDEX_FILE="+indexFile)
	}
	env = append(env, extraEnv...)
	cmd.Env = env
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

func validateWorkspaceName(ws string) error {
	invalid := func(msg string) error {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, msg, false, nil)
	}
	if ws == "" || len(ws) > maxWorkspaceLen {
		return invalid(fmt.Sprintf("attempt: invalid workspace name %q", ws))
	}
	if strings.Contains(ws, "..") || strings.HasPrefix(ws, ".") || strings.HasPrefix(ws, "-") || strings.HasSuffix(ws, ".") {
		return invalid(fmt.Sprintf("attempt: invalid workspace name %q", ws))
	}
	if strings.HasSuffix(strings.ToLower(ws), ".lock") {
		return invalid(fmt.Sprintf("attempt: workspace name %q must not end with .lock", ws))
	}
	for i := 0; i < len(ws); i++ {
		ch := ws[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'
		if !ok {
			return invalid(fmt.Sprintf("attempt: illegal character in workspace name %q", ws))
		}
	}
	sampleRef := AttemptRefPrefix + ws + "/" + strings.Repeat("a", 40)
	if !gitplumb.IsValidGitRefName(sampleRef) {
		return invalid(fmt.Sprintf("attempt: workspace name %q produces invalid git ref %q", ws, sampleRef))
	}
	return nil
}

func kindToMode(kind string) string {
	switch kind {
	case "exec":
		return "100755"
	case "symlink":
		return "120000"
	default:
		return "100644"
	}
}

func modeToKind(mode string) string {
	switch mode {
	case "100755":
		return "exec"
	case "120000":
		return "symlink"
	default:
		return "file"
	}
}

func mustMarshalRecord(rec *CheckpointRecord) []byte {
	// Re-use strict canonical encoding via standard JSON marshal followed by JCS.
	// CheckpointRecord contains only plain JSON types (no maps/floats/duplicates).
	b, err := marshalPlainJSON(rec)
	if err != nil {
		panic(err)
	}
	return b
}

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

func lookPathClean(file, cleanPATH string) (string, error) {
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
