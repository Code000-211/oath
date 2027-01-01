package attempt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
)

const (
	// SchemaVersionDerivedIndex identifies the optional derived local checkpoint index.
	SchemaVersionDerivedIndex = "oath.attempt-index/v1"
	// DefaultIndexOpenTimeout bounds lock acquisition so contention never stalls verification.
	DefaultIndexOpenTimeout = 50 * time.Millisecond
	maxDerivedIndexBytes    = 16 * 1024 * 1024
)

// ErrIndexContention is returned when the derived index lock cannot be acquired
// within the bounded open timeout. Callers must treat this as a cache miss.
var ErrIndexContention = errors.New("attempt: derived index lock contention (fallback to miss)")

type persistedDerivedIndex struct {
	SchemaVersion string                      `json:"schema_version"`
	Records       map[string]CheckpointRecord `json:"records"`
	UpdatedAt     time.Time                   `json:"updated_at"`
}

// DerivedIndex is an optional local atomic-JSON index guarded by syscall.Flock
// with a strict bounded lock timeout. It holds NO persistent file descriptor
// between operations, can be closed explicitly before running verifiers, and
// can be cleanly rebuilt from Git refs/oath/attempts/... after loss/corruption.
type DerivedIndex struct {
	path        string
	lockPath    string
	openTimeout time.Duration

	mu     sync.Mutex
	closed bool
}

// NewDerivedIndex creates an optional DerivedIndex backed by path.
func NewDerivedIndex(path string, openTimeout time.Duration) (*DerivedIndex, error) {
	if path == "" {
		return nil, errors.New("attempt: derived index path must not be empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("attempt: abs index path: %w", err)
	}
	if openTimeout <= 0 {
		openTimeout = DefaultIndexOpenTimeout
	}
	return &DerivedIndex{
		path:        abs,
		lockPath:    abs + ".lock",
		openTimeout: openTimeout,
	}, nil
}

// Path returns the index file path.
func (d *DerivedIndex) Path() string {
	return d.path
}

// LockPath returns the lock file path used for flock serialization.
func (d *DerivedIndex) LockPath() string {
	return d.lockPath
}

// Close marks the index closed. Because every operation opens, acquires flock,
// completes, unlocks, and closes immediately, Close guarantees no open fd/lock
// remains before verifiers execute.
func (d *DerivedIndex) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	return nil
}

// Reopen re-enables operations after Close.
func (d *DerivedIndex) Reopen() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = false
}

// IsClosed reports whether the index is closed.
func (d *DerivedIndex) IsClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// Put stores a checkpoint record in the derived index with bounded flock wait.
// Returns ErrIndexContention on lock timeout without blocking.
func (d *DerivedIndex) Put(rec CheckpointRecord) error {
	if rec.CommitOID == "" {
		return errors.New("attempt: cannot index checkpoint without commit_oid")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrIndexContention
	}
	unlock, err := d.lockWithTimeout()
	if err != nil {
		return err
	}
	defer unlock()

	idx, err := d.loadUnlocked()
	if err != nil {
		// On corruption, rebuild cleanly into a fresh in-memory map rather than blocking.
		idx = persistedDerivedIndex{
			SchemaVersion: SchemaVersionDerivedIndex,
			Records:       make(map[string]CheckpointRecord),
		}
	}
	idx.Records[rec.CommitOID] = rec
	idx.UpdatedAt = time.Now().UTC()
	return d.saveAtomicUnlocked(&idx)
}

// Get fetches a checkpoint record by commit OID. On contention, missing file,
// closed index, or corruption it falls back cleanly to (zero, false, nil) or
// ErrIndexContention (never stalling verification).
func (d *DerivedIndex) Get(commitOID string) (CheckpointRecord, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return CheckpointRecord{}, false, nil
	}
	unlock, err := d.lockWithTimeout()
	if err != nil {
		if errors.Is(err, ErrIndexContention) {
			return CheckpointRecord{}, false, nil
		}
		return CheckpointRecord{}, false, err
	}
	defer unlock()

	idx, err := d.loadUnlocked()
	if err != nil {
		return CheckpointRecord{}, false, nil
	}
	rec, ok := idx.Records[commitOID]
	return rec, ok, nil
}

// List returns indexed checkpoint records (filtered by workspace if non-empty).
// Returns hit=false cleanly on contention, loss, or corruption.
func (d *DerivedIndex) List(workspace string) ([]CheckpointRecord, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, false, nil
	}
	unlock, err := d.lockWithTimeout()
	if err != nil {
		if errors.Is(err, ErrIndexContention) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer unlock()

	idx, err := d.loadUnlocked()
	if err != nil {
		return nil, false, nil
	}
	out := make([]CheckpointRecord, 0, len(idx.Records))
	for _, rec := range idx.Records {
		if workspace != "" && rec.Workspace != workspace {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Workspace != out[j].Workspace {
			return out[i].Workspace < out[j].Workspace
		}
		return out[i].CommitOID < out[j].CommitOID
	})
	return out, true, nil
}

// RebuildFromRefs cleanly reconstructs 100% of the derived index from Git
// refs/oath/attempts/... commits after index deletion or corruption.
func (d *DerivedIndex) RebuildFromRefs(ctx context.Context, mgr *CheckpointManager) (int, error) {
	if mgr == nil {
		return 0, errors.New("attempt: manager must not be nil")
	}
	records, err := mgr.ListFromRefs(ctx, "")
	if err != nil {
		return 0, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = false

	unlock, err := d.lockWithTimeout()
	if err != nil {
		return 0, err
	}
	defer unlock()

	idx := persistedDerivedIndex{
		SchemaVersion: SchemaVersionDerivedIndex,
		Records:       make(map[string]CheckpointRecord, len(records)),
		UpdatedAt:     time.Now().UTC(),
	}
	for _, rec := range records {
		idx.Records[rec.CommitOID] = rec
	}
	if err := d.saveAtomicUnlocked(&idx); err != nil {
		return 0, err
	}
	return len(records), nil
}

func (d *DerivedIndex) lockWithTimeout() (func(), error) {
	if err := os.MkdirAll(filepath.Dir(d.lockPath), 0o700); err != nil {
		return nil, fmt.Errorf("attempt: mkdir index dir: %w", err)
	}
	if fi, err := os.Lstat(d.lockPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("attempt: refusing symlink lock path %q", d.lockPath)
	}
	f, err := os.OpenFile(d.lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("attempt: open lock file: %w", err)
	}
	deadline := time.Now().Add(d.openTimeout)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("attempt: flock %s: %w", d.lockPath, err)
		}
		if !time.Now().Before(deadline) {
			_ = f.Close()
			return nil, ErrIndexContention
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (d *DerivedIndex) loadUnlocked() (persistedDerivedIndex, error) {
	if fi, err := os.Lstat(d.path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return persistedDerivedIndex{}, fmt.Errorf("attempt: refusing symlink index path %q", d.path)
	}
	f, err := os.OpenFile(d.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return persistedDerivedIndex{
				SchemaVersion: SchemaVersionDerivedIndex,
				Records:       make(map[string]CheckpointRecord),
			}, nil
		}
		return persistedDerivedIndex{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxDerivedIndexBytes+1))
	if err != nil {
		return persistedDerivedIndex{}, err
	}
	if len(data) > maxDerivedIndexBytes {
		return persistedDerivedIndex{}, fmt.Errorf("attempt: derived index exceeds %d byte cap", maxDerivedIndexBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return persistedDerivedIndex{
			SchemaVersion: SchemaVersionDerivedIndex,
			Records:       make(map[string]CheckpointRecord),
		}, nil
	}
	var idx persistedDerivedIndex
	if err := receipt.DecodeStrictJSON(data, &idx); err != nil {
		return persistedDerivedIndex{}, err
	}
	if idx.SchemaVersion != SchemaVersionDerivedIndex {
		return persistedDerivedIndex{}, fmt.Errorf("attempt: unsupported derived index schema %q", idx.SchemaVersion)
	}
	if idx.Records == nil {
		idx.Records = make(map[string]CheckpointRecord)
	}
	return idx, nil
}

func (d *DerivedIndex) saveAtomicUnlocked(idx *persistedDerivedIndex) error {
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		return err
	}
	dir := filepath.Dir(d.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(d.path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("attempt: refusing symlink index target path %q", d.path)
	}
	tmp, err := os.CreateTemp(dir, ".oath-attempt-idx-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(canon); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, d.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func marshalPlainJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}
