package swarmwriter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// SchemaVersionWitnessStore identifies the isolated witness quarantine store.
const SchemaVersionWitnessStore = "oath.witness-store/v1"

const maxWitnessStoreBytes = 16 * 1024 * 1024

// WitnessRecord captures a sanitized peer/auditor witness written completely
// outside the publication lock path.
type WitnessRecord struct {
	WitnessID  string                  `json:"witness_id"`
	CaseID     string                  `json:"case_id,omitempty"`
	Verdict    string                  `json:"verdict"`
	ErrorEnum  string                  `json:"error_enum,omitempty"`
	SpecRef    string                  `json:"spec_ref,omitempty"`
	OriginTier oath.IsolationTier      `json:"origin_tier"`
	Tainted    bool                    `json:"tainted"`
	Hidden     bool                    `json:"hidden,omitempty"`
	Finding    *oath.DiagnosticFinding `json:"finding,omitempty"`
	RecordedAt time.Time               `json:"recorded_at"`
}

type persistedWitnessStore struct {
	SchemaVersion string          `json:"schema_version"`
	Witnesses     []WitnessRecord `json:"witnesses"`
}

// WitnessStore persists witness records under its own independent mutex and
// flock file, completely decoupled from Coordinator.pubMu.
type WitnessStore struct {
	path     string
	lockPath string
	mu       sync.Mutex
}

// NewWitnessStore constructs an isolated WitnessStore backed by path.
func NewWitnessStore(path string) (*WitnessStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("swarmwriter: witness store path must not be empty")
	}
	return &WitnessStore{
		path:     path,
		lockPath: path + ".lock",
	}, nil
}

// Append sanitizes and appends a witness record using ONLY the witness lock.
func (w *WitnessStore) Append(rec WitnessRecord) error {
	if strings.TrimSpace(rec.WitnessID) == "" {
		return errors.New("swarmwriter: witness_id must not be empty")
	}
	if rec.RecordedAt.IsZero() {
		rec.RecordedAt = time.Now().UTC()
	}
	if rec.Hidden {
		rec.CaseID = ""
		rec.SpecRef = ""
		if rec.ErrorEnum != "" {
			rec.ErrorEnum = oath.SafeReasonCode(rec.ErrorEnum)
		}
	}
	if rec.Finding != nil {
		san := receipt.SanitizePeerFinding(*rec.Finding, rec.Hidden)
		rec.Finding = &san
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	unlock, err := lockFileExclusive(w.lockPath)
	if err != nil {
		return err
	}
	defer unlock()

	st, err := w.loadUnlocked()
	if err != nil {
		return err
	}
	st.Witnesses = append(st.Witnesses, rec)
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		return err
	}
	return writeFileAtomic(w.path, canon, 0o600)
}

// List returns all recorded witnesses using ONLY the witness lock.
func (w *WitnessStore) List() ([]WitnessRecord, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	unlock, err := lockFileExclusive(w.lockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := w.loadUnlocked()
	if err != nil {
		return nil, err
	}
	out := make([]WitnessRecord, len(st.Witnesses))
	copy(out, st.Witnesses)
	return out, nil
}

func (w *WitnessStore) loadUnlocked() (*persistedWitnessStore, error) {
	if fi, err := os.Lstat(w.path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("swarmwriter: refusing symlink witness store path %q", w.path)
	}
	f, err := os.OpenFile(w.path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &persistedWitnessStore{
				SchemaVersion: SchemaVersionWitnessStore,
				Witnesses:     []WitnessRecord{},
			}, nil
		}
		return nil, fmt.Errorf("swarmwriter: read witness store: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxWitnessStoreBytes+1))
	if err != nil {
		return nil, fmt.Errorf("swarmwriter: read witness store: %w", err)
	}
	if len(data) > maxWitnessStoreBytes {
		return nil, fmt.Errorf("swarmwriter: witness store exceeds %d byte cap", maxWitnessStoreBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return &persistedWitnessStore{
			SchemaVersion: SchemaVersionWitnessStore,
			Witnesses:     []WitnessRecord{},
		}, nil
	}
	var st persistedWitnessStore
	if err := receipt.DecodeStrictJSON(data, &st); err != nil {
		return nil, fmt.Errorf("swarmwriter: decode witness store: %w", err)
	}
	if st.SchemaVersion != SchemaVersionWitnessStore {
		return nil, fmt.Errorf("swarmwriter: unsupported witness store schema %q", st.SchemaVersion)
	}
	return &st, nil
}
