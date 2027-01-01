// Package publish implements write-once receipt binding, setup qualification,
// conditional target-ref publication, and crash reconciliation (R42, R43, R48-R51).
package publish

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	bindingStoreSchemaVersion              = "oath.binding-store/v1"
	maxBindingStoreFileBytes               = 64 << 20
	initialEvaluationJournalTailChunkBytes = 4 << 10
	maxEvaluationJournalTailChunkBytes     = 64 << 10
)

// BindingKeyString returns an unambiguous canonical string key for a ReceiptBindingKey.
func BindingKeyString(key oath.ReceiptBindingKey) string {
	b, _ := json.Marshal([]string{key.ProjectID, key.TargetRef, key.BaseCommit, key.CandidateCommit})
	return string(b)
}

// BindingRecord holds the write-once eligible receipt binding for (project, ref, B, C).
type BindingRecord struct {
	Key           oath.ReceiptBindingKey `json:"key"`
	ReceiptDigest string                 `json:"receipt_digest"`
	Receipt       oath.AdmissionReceipt  `json:"receipt"`
	BoundAt       time.Time              `json:"bound_at"`
}

// WaiverReservation records an exclusive in-flight reservation of a one-use waiver
// tied to a specific bound (project, ref, B, C, receipt_digest) transition before
// final consumption upon confirmed publication (R47, R50).
type WaiverReservation struct {
	BindingKey    string    `json:"binding_key"`
	ReceiptDigest string    `json:"receipt_digest"`
	ReservedAt    time.Time `json:"reserved_at"`
}

// ConsumedWaiverRecord records which bound transition durably consumed a one-use waiver.
type ConsumedWaiverRecord struct {
	BindingKey    string    `json:"binding_key,omitempty"`
	ReceiptDigest string    `json:"receipt_digest,omitempty"`
	ConsumedAt    time.Time `json:"consumed_at,omitempty"`
}

type persistedBindingStore struct {
	SchemaVersion      string                           `json:"schema_version"`
	Bindings           map[string]BindingRecord         `json:"bindings"`
	Evaluations        map[string][]oath.GateEvaluation `json:"evaluations"`
	ReservedWaivers    map[string]WaiverReservation     `json:"reserved_waivers,omitempty"`
	ConsumedWaivers    map[string]bool                  `json:"consumed_waivers,omitempty"`
	ConsumedWaiverMeta map[string]ConsumedWaiverRecord  `json:"consumed_waiver_meta,omitempty"`
}

// BindingStore is a thread-safe, cross-process-locked, optionally durable JSON
// store for write-once eligible publication bindings, append-only intermediate
// gate evaluations, and 2-phase reserved/consumed one-use waivers.
// All disk I/O runs off the read lock.
type BindingStore struct {
	path    string
	writeMu sync.Mutex

	mu                 sync.RWMutex
	bindings           map[string]BindingRecord
	legacyEvaluations  map[string][]oath.GateEvaluation
	evaluations        map[string][]oath.GateEvaluation
	reservedWaivers    map[string]WaiverReservation
	consumedWaivers    map[string]bool
	consumedWaiverMeta map[string]ConsumedWaiverRecord
}

// NewBindingStore opens or initializes a BindingStore. An empty path runs in memory.
func NewBindingStore(path string) (*BindingStore, error) {
	s := &BindingStore{
		path:               path,
		bindings:           make(map[string]BindingRecord),
		legacyEvaluations:  make(map[string][]oath.GateEvaluation),
		evaluations:        make(map[string][]oath.GateEvaluation),
		reservedWaivers:    make(map[string]WaiverReservation),
		consumedWaivers:    make(map[string]bool),
		consumedWaiverMeta: make(map[string]ConsumedWaiverRecord),
	}
	if path == "" {
		return s, nil
	}
	if err := s.reloadMainLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// checkNoSymlinkAncestors walks every path component from root down to the
// deepest existing component of path (including path itself if it exists),
// failing closed with StatusPolicyViolation/ReasonEscapingSymlinkOrCollision
// if any component is a symlink (P2-P0-1).
func checkNoSymlinkAncestors(path string) error {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("resolve binding store path %q: %v", path, err), false, err)
	}
	cleaned := filepath.Clean(absPath)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	sep := string(filepath.Separator)
	var cur string
	if strings.HasPrefix(rest, sep) {
		cur = vol + sep
		rest = strings.TrimPrefix(rest, sep)
	} else {
		cur = vol
	}
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, sep)
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" || cur == sep {
			cur = cur + part
		} else {
			cur = filepath.Join(cur, part)
		}
		info, lErr := os.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				return nil
			}
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat path component %q: %v", cur, lErr), false, lErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink component %q in binding store path", cur), false, nil)
		}
		isLast := i == len(parts)-1
		if !isLast && !info.IsDir() {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("ancestor %q of binding store is not a directory", cur), false, nil)
		}
	}
	return nil
}

func wrapStoreErr(err error, fallbackMsg string) error {
	var ge *oath.GateError
	if errors.As(err, &ge) {
		return ge
	}
	if errors.Is(err, syscall.ELOOP) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fallbackMsg+": symlink rejected", false, err)
	}
	return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fallbackMsg, true, err)
}

func readRegularNoFollow(path string, maxBytes int64) ([]byte, error) {
	if err := checkNoSymlinkAncestors(path); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink binding store %q", path), false, nil)
	}
	if !info.Mode().IsRegular() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("binding store %q must be a regular file", path), false, nil)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink binding store %q", path), false, err)
		}
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("binding store %q exceeds %d-byte limit", path, maxBytes), false, nil)
	}
	return data, nil
}

// EvaluationJournalPath returns the path to the O(1) append-only NDJSON
// sidecar journal storing durable R43 GateEvaluation history for storePath.
func EvaluationJournalPath(storePath string) string {
	return storePath + ".evals.jsonl"
}

// Test-only atomic counters to verify O(1) read behavior without altering
// production persistence semantics.
var (
	bindingMainReadsForTest     int64
	bindingJournalReadsForTest  int64
	bindingTailReadBytesForTest int64
	bindingReadHooksMu          sync.Mutex
	bindingReadHooksEnabled     bool
)

func recordMainStoreRead() {
	bindingReadHooksMu.Lock()
	if bindingReadHooksEnabled {
		bindingMainReadsForTest++
	}
	bindingReadHooksMu.Unlock()
}

func recordEvalJournalRead() {
	bindingReadHooksMu.Lock()
	if bindingReadHooksEnabled {
		bindingJournalReadsForTest++
	}
	bindingReadHooksMu.Unlock()
}

func recordEvalTailReadBytes(n int64) {
	bindingReadHooksMu.Lock()
	if bindingReadHooksEnabled {
		bindingTailReadBytesForTest += n
	}
	bindingReadHooksMu.Unlock()
}

// validateEvaluationJournalMeta performs an O(1) metadata-only safety check
// (no symlinked ancestors, non-symlink regular file, within max size) without
// scanning the journal's NDJSON lines.
func validateEvaluationJournalMeta(storePath string) error {
	journalPath := EvaluationJournalPath(storePath)
	if err := checkNoSymlinkAncestors(journalPath); err != nil {
		return err
	}
	info, err := os.Lstat(journalPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink evaluation journal %q", journalPath), false, nil)
	}
	if !info.Mode().IsRegular() {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("evaluation journal %q must be a regular file", journalPath), false, nil)
	}
	if info.Size() > maxBindingStoreFileBytes {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("evaluation journal %q exceeds %d-byte limit", journalPath, maxBindingStoreFileBytes), false, nil)
	}
	return nil
}

func readEvaluationJournal(storePath string) (map[string][]oath.GateEvaluation, bool, error) {
	journalPath := EvaluationJournalPath(storePath)
	data, err := readRegularNoFollow(journalPath, maxBindingStoreFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	recordEvalJournalRead()
	if len(data) > 0 && data[len(data)-1] != '\n' {
		return nil, true, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("evaluation journal %q has incomplete trailing record (missing trailing newline)", journalPath),
			false,
			nil,
		)
	}
	out := make(map[string][]oath.GateEvaluation)
	lines := bytes.Split(data, []byte{'\n'})
	for idx, rawLine := range lines {
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 {
			continue
		}
		var ev oath.GateEvaluation
		if decErr := receipt.DecodeStrictJSON(line, &ev); decErr != nil {
			return nil, true, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("decode evaluation journal %q line %d: %v", journalPath, idx+1, decErr), false, decErr)
		}
		if ev.Status == oath.StatusEligible || ev.Status == oath.StatusLanded {
			return nil, true, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("evaluation journal %q line %d contains invalid %q status", journalPath, idx+1, ev.Status), false, nil)
		}
		sanitized := receipt.SanitizeGateEvaluation(cloneEvaluation(ev))
		key := oath.ReceiptBindingKey{
			ProjectID:       sanitized.ProjectID,
			TargetRef:       sanitized.TargetRef,
			BaseCommit:      sanitized.BaseCommit,
			CandidateCommit: sanitized.CandidateCommit,
		}
		kStr := BindingKeyString(key)
		out[kStr] = append(out[kStr], sanitized)
	}
	return out, true, nil
}

func readExactAt(f *os.File, buf []byte, offset int64) error {
	var done int
	for done < len(buf) {
		n, err := f.ReadAt(buf[done:], offset+int64(done))
		if n > 0 {
			done += n
			recordEvalTailReadBytes(int64(n))
		}
		if err != nil {
			if errors.Is(err, io.EOF) && done == len(buf) {
				return nil
			}
			return err
		}
		if n == 0 {
			return io.ErrUnexpectedEOF
		}
	}
	return nil
}

// validateEvaluationJournalTail locates and validates ONLY the final record of an
// already-open journal fd under the exclusive store lock BEFORE appending a new
// record. It starts with a small 4 KiB backward read and extends backward only
// until the preceding '\n' delimiter or file start (never rescanning earlier
// records), preserving any valid prefix untouched if an interrupted write left
// an incomplete or corrupt tail and supporting arbitrarily large valid records
// up to maxBindingStoreFileBytes.
func validateEvaluationJournalTail(f *os.File, size int64, journalPath string) error {
	if size == 0 {
		return nil
	}

	firstStart := size - int64(initialEvaluationJournalTailChunkBytes)
	if firstStart < 0 {
		firstStart = 0
	}
	firstBuf := make([]byte, size-firstStart)
	if err := readExactAt(f, firstBuf, firstStart); err != nil {
		return err
	}
	if firstBuf[len(firstBuf)-1] != '\n' {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("evaluation journal %q has incomplete trailing record (missing trailing newline); refusing append to preserve valid prefix", journalPath),
			false,
			nil,
		)
	}

	// Fast path: typical small record whose preceding delimiter (or file start)
	// sits inside the initial 4 KiB tail chunk — zero additional reads!
	trimmedFirst := bytes.TrimRight(firstBuf, "\r\n")
	if len(trimmedFirst) > 0 {
		if prevNL := bytes.LastIndexByte(trimmedFirst, '\n'); prevNL >= 0 {
			return validateJournalTailRecord(bytes.TrimSpace(trimmedFirst[prevNL+1:]), journalPath)
		}
		if firstStart == 0 {
			return validateJournalTailRecord(bytes.TrimSpace(trimmedFirst), journalPath)
		}
	} else if firstStart == 0 {
		// File contains only blank newlines.
		return nil
	}

	// General path: step backward with bounded growing chunks (up to 64 KiB/step)
	// to locate the exact [lineStart, lineEnd) byte range of the final non-empty record.
	var (
		lineEnd   int64 = -1
		lineStart int64 = -1
		curEnd    int64 = firstStart
		chunkSize int64 = int64(initialEvaluationJournalTailChunkBytes) * 2
	)
	if len(trimmedFirst) > 0 {
		lineEnd = firstStart + int64(len(trimmedFirst))
	}

	for curEnd > 0 && lineStart < 0 {
		curStart := curEnd - chunkSize
		if curStart < 0 {
			curStart = 0
		}
		buf := make([]byte, curEnd-curStart)
		if err := readExactAt(f, buf, curStart); err != nil {
			return err
		}
		if lineEnd < 0 {
			trimmed := bytes.TrimRight(buf, "\r\n")
			if len(trimmed) > 0 {
				lineEnd = curStart + int64(len(trimmed))
				if prevNL := bytes.LastIndexByte(trimmed, '\n'); prevNL >= 0 {
					lineStart = curStart + int64(prevNL) + 1
					break
				}
			}
		} else {
			if prevNL := bytes.LastIndexByte(buf, '\n'); prevNL >= 0 {
				lineStart = curStart + int64(prevNL) + 1
				break
			}
		}
		curEnd = curStart
		if chunkSize < int64(maxEvaluationJournalTailChunkBytes) {
			chunkSize *= 2
			if chunkSize > int64(maxEvaluationJournalTailChunkBytes) {
				chunkSize = int64(maxEvaluationJournalTailChunkBytes)
			}
		}
	}

	if lineEnd < 0 {
		// Entire file consists only of blank newlines.
		return nil
	}
	if lineStart < 0 {
		lineStart = 0
	}
	lineLen := lineEnd - lineStart
	if lineLen <= 0 || lineLen > maxBindingStoreFileBytes {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("evaluation journal %q trailing record has invalid length %d", journalPath, lineLen),
			false,
			nil,
		)
	}

	var lastLine []byte
	if lineStart >= firstStart {
		lastLine = bytes.TrimSpace(firstBuf[lineStart-firstStart : lineEnd-firstStart])
	} else {
		rawLine := make([]byte, lineLen)
		if err := readExactAt(f, rawLine, lineStart); err != nil {
			return err
		}
		lastLine = bytes.TrimSpace(rawLine)
	}
	return validateJournalTailRecord(lastLine, journalPath)
}

func validateJournalTailRecord(lastLine []byte, journalPath string) error {
	var tailEv oath.GateEvaluation
	if decErr := receipt.DecodeStrictJSON(lastLine, &tailEv); decErr != nil {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("evaluation journal %q has incomplete or corrupt trailing record: %v; refusing append to preserve valid prefix", journalPath, decErr),
			false,
			decErr,
		)
	}
	if tailEv.Status == "" || tailEv.Status == oath.StatusEligible || tailEv.Status == oath.StatusLanded || strings.TrimSpace(tailEv.ProjectID) == "" {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("evaluation journal %q trailing record contains invalid status %q or missing project_id", journalPath, tailEv.Status),
			false,
			nil,
		)
	}
	return nil
}

func appendEvaluationJournalLine(storePath string, eval oath.GateEvaluation) error {
	journalPath := EvaluationJournalPath(storePath)
	if err := checkNoSymlinkAncestors(journalPath); err != nil {
		return err
	}
	dir := filepath.Dir(journalPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(journalPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink evaluation journal %q", journalPath), false, nil)
		}
		if !fi.Mode().IsRegular() {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("evaluation journal %q must be a regular file", journalPath), false, nil)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	line, err := json.Marshal(eval)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	f, err := os.OpenFile(journalPath, os.O_CREATE|os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink evaluation journal %q", journalPath), false, err)
		}
		return err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("evaluation journal %q must be a regular file", journalPath), false, nil)
	}
	origSize := fi.Size()

	// Check projected file size under the exclusive store lock BEFORE writing a
	// single byte so an append can never cross maxBindingStoreFileBytes (64 MiB)
	// and render prior history unreadable.
	if origSize > maxBindingStoreFileBytes || int64(len(line)) > maxBindingStoreFileBytes-origSize {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("appending %d bytes to evaluation journal %q (current size %d) would exceed %d-byte limit", len(line), journalPath, origSize, maxBindingStoreFileBytes),
			false,
			nil,
		)
	}

	// Verify the last complete record boundary in O(1) bounded tail reads BEFORE
	// appending so an interrupted prior write is reported explicitly and the valid
	// prefix is preserved untouched.
	if err := validateEvaluationJournalTail(f, origSize, journalPath); err != nil {
		return err
	}

	n, err := f.Write(line)
	if err != nil || n != len(line) {
		_ = f.Truncate(origSize)
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(origSize)
		return err
	}
	return nil
}

func mergeEvaluationMaps(legacy, journal map[string][]oath.GateEvaluation) map[string][]oath.GateEvaluation {
	merged := make(map[string][]oath.GateEvaluation, len(legacy)+len(journal))
	for k, evs := range legacy {
		cp := make([]oath.GateEvaluation, len(evs))
		for i, ev := range evs {
			cp[i] = cloneEvaluation(ev)
		}
		merged[k] = cp
	}
	for k, evs := range journal {
		for _, ev := range evs {
			merged[k] = append(merged[k], cloneEvaluation(ev))
		}
	}
	return merged
}

// LoadBindingStoreSnapshot reads all persisted non-eligible GateEvaluations
// (merging both legacy binding-store.json entries and the O(1) append-only
// .evals.jsonl journal) and write-once eligible bindings from path strictly
// read-only (zero writes, zero lock-file creation, O_NOFOLLOW symlink rejection).
// Safe alongside concurrent atomic-rename and append-only writers (R43, R52).
func LoadBindingStoreSnapshot(path string) ([]oath.GateEvaluation, []BindingRecord, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "binding store path must be non-empty", false, nil)
	}
	var (
		ps       persistedBindingStore
		hasMain  bool
		evals    []oath.GateEvaluation
		bindings []BindingRecord
	)
	data, err := readRegularNoFollow(path, maxBindingStoreFileBytes)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
	} else {
		hasMain = true
		if len(bytes.TrimSpace(data)) > 0 {
			if err := receipt.DecodeStrictJSON(data, &ps); err != nil {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("decode binding store %q: %v", path, err), false, err)
			}
			if ps.SchemaVersion != "" && ps.SchemaVersion != bindingStoreSchemaVersion {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported binding store schema version %q", ps.SchemaVersion), false, nil)
			}
			for _, list := range ps.Evaluations {
				for _, ev := range list {
					if ev.Status == oath.StatusEligible || ev.Status == oath.StatusLanded {
						return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("binding store %q contains invalid %q status in evaluations", path, ev.Status), false, nil)
					}
					evals = append(evals, receipt.SanitizeGateEvaluation(cloneEvaluation(ev)))
				}
			}
			for _, b := range ps.Bindings {
				bindings = append(bindings, cloneBinding(b))
			}
		}
	}

	journalEvals, hasJournal, jErr := readEvaluationJournal(path)
	if jErr != nil {
		return nil, nil, jErr
	}
	if !hasMain && !hasJournal {
		return nil, nil, os.ErrNotExist
	}
	for _, list := range journalEvals {
		for _, ev := range list {
			evals = append(evals, receipt.SanitizeGateEvaluation(cloneEvaluation(ev)))
		}
	}

	sort.Slice(evals, func(i, j int) bool {
		if !evals[i].EvaluatedAt.Equal(evals[j].EvaluatedAt) {
			return evals[i].EvaluatedAt.Before(evals[j].EvaluatedAt)
		}
		if evals[i].EvalID != evals[j].EvalID {
			return evals[i].EvalID < evals[j].EvalID
		}
		return evals[i].CandidateCommit < evals[j].CandidateCommit
	})
	sort.Slice(bindings, func(i, j int) bool {
		if !bindings[i].BoundAt.Equal(bindings[j].BoundAt) {
			return bindings[i].BoundAt.Before(bindings[j].BoundAt)
		}
		return bindings[i].ReceiptDigest < bindings[j].ReceiptDigest
	})
	return evals, bindings, nil
}

// reloadMainLocked reads and validates ONLY the compact main binding-store.json
// (bindings, legacy evaluations, reserved/consumed waivers) plus an O(1) symlink/size
// check on the sidecar .evals.jsonl journal, avoiding O(N) full-journal parsing on
// hot paths that never inspect evaluation history (gate, publish, waiver checks).
func (s *BindingStore) reloadMainLocked() error {
	if s.path == "" {
		return nil
	}
	bindings := make(map[string]BindingRecord)
	legacyEvals := make(map[string][]oath.GateEvaluation)
	reserved := make(map[string]WaiverReservation)
	consumed := make(map[string]bool)
	consumedMeta := make(map[string]ConsumedWaiverRecord)

	data, err := readRegularNoFollow(s.path, maxBindingStoreFileBytes)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			var ge *oath.GateError
			if errors.As(err, &ge) {
				return ge
			}
			return fmt.Errorf("read binding store %q: %w", s.path, err)
		}
	} else {
		recordMainStoreRead()
		if len(bytes.TrimSpace(data)) > 0 {
			var ps persistedBindingStore
			if err := receipt.DecodeStrictJSON(data, &ps); err != nil {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("decode binding store %q: %v", s.path, err), false, err)
			}
			if ps.SchemaVersion != "" && ps.SchemaVersion != bindingStoreSchemaVersion {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported binding store schema version %q", ps.SchemaVersion), false, nil)
			}
			for k, v := range ps.Bindings {
				bindings[k] = cloneBinding(v)
			}
			for k, evs := range ps.Evaluations {
				cp := make([]oath.GateEvaluation, len(evs))
				for i, ev := range evs {
					if ev.Status == oath.StatusEligible || ev.Status == oath.StatusLanded {
						return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("binding store %q contains invalid %q status in evaluations", s.path, ev.Status), false, nil)
					}
					cp[i] = cloneEvaluation(ev)
				}
				legacyEvals[k] = cp
			}
			for wid, resv := range ps.ReservedWaivers {
				if wid != "" && resv.BindingKey != "" && resv.ReceiptDigest != "" {
					reserved[wid] = resv
				}
			}
			for wid, used := range ps.ConsumedWaivers {
				if used && wid != "" {
					consumed[wid] = true
					delete(reserved, wid)
				}
			}
			for wid, meta := range ps.ConsumedWaiverMeta {
				if wid != "" {
					consumedMeta[wid] = meta
					consumed[wid] = true
					delete(reserved, wid)
				}
			}
		}
	}

	if err := validateEvaluationJournalMeta(s.path); err != nil {
		return err
	}

	s.mu.Lock()
	s.bindings = bindings
	s.legacyEvaluations = legacyEvals
	s.reservedWaivers = reserved
	s.consumedWaivers = consumed
	s.consumedWaiverMeta = consumedMeta
	s.mu.Unlock()
	return nil
}

// reloadWithJournalLocked reloads main binding-store.json AND parses/validates
// the full append-only .evals.jsonl evaluation history journal.
func (s *BindingStore) reloadWithJournalLocked() error {
	if err := s.reloadMainLocked(); err != nil {
		return err
	}
	if s.path == "" {
		return nil
	}
	journalEvals, _, jErr := readEvaluationJournal(s.path)
	if jErr != nil {
		return jErr
	}
	s.mu.Lock()
	s.evaluations = mergeEvaluationMaps(s.legacyEvaluations, journalEvals)
	s.mu.Unlock()
	return nil
}

// refreshMainForRead reloads main binding-store.json under a shared cross-process
// lock without parsing the append-only .evals.jsonl evaluation journal.
func (s *BindingStore) refreshMainForRead() {
	if s.path == "" {
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	unlock, err := lockFileShared(s.path + ".lock")
	if err != nil {
		return
	}
	defer unlock()
	_ = s.reloadMainLocked()
}

// refreshWithJournalForRead reloads both main binding-store.json and the full
// .evals.jsonl evaluation history journal under a shared cross-process lock.
// If journal validation fails (e.g., incomplete/corrupt tail), in-memory
// evaluations are cleared so readers never observe misleading partial state.
func (s *BindingStore) refreshWithJournalForRead() {
	if s.path == "" {
		return
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	unlock, err := lockFileShared(s.path + ".lock")
	if err != nil {
		s.mu.Lock()
		s.evaluations = make(map[string][]oath.GateEvaluation)
		s.mu.Unlock()
		return
	}
	defer unlock()
	if err := s.reloadWithJournalLocked(); err != nil {
		s.mu.Lock()
		s.evaluations = make(map[string][]oath.GateEvaluation)
		s.mu.Unlock()
	}
}

// validateEligibleReceipt verifies AdmissionReceipt schema/completeness AND
// exact canonical SHA-256 digest binding (P0-14).
func validateEligibleReceipt(r *oath.AdmissionReceipt, receiptDigest string) error {
	if r == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt must not be nil", false, nil)
	}
	if receiptDigest == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "receipt_digest must be non-empty", false, nil)
	}
	if r.Status != oath.StatusEligible {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("only eligible receipts may consume write-once binding, got %q", r.Status),
			false,
			nil,
		)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "marshal admission receipt", false, err)
	}
	if _, err := receipt.ValidateAdmissionReceipt(raw); err != nil {
		return err
	}
	computedDigest, err := receipt.SHA256Canonical(r)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "canonicalize admission receipt", false, err)
	}
	if computedDigest != receiptDigest {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("receipt_digest mismatch: computed %q, got %q", computedDigest, receiptDigest),
			false,
			nil,
		)
	}
	return nil
}

// BindEligible performs a strictly conditional write-once create for (project, ref, B, C).
// Intermediate non-eligible evaluations are rejected (R43, R50).
// Re-binding the exact same receiptDigest returns the existing record with created=false.
// Re-binding a different receiptDigest returns a GateError with ReasonReceiptAlreadyBound.
func (s *BindingStore) BindEligible(key oath.ReceiptBindingKey, recInput *oath.AdmissionReceipt, receiptDigest string) (*BindingRecord, bool, error) {
	if key.ProjectID == "" || key.TargetRef == "" || key.BaseCommit == "" || key.CandidateCommit == "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "binding key fields must be non-empty", false, nil)
	}
	if err := validateEligibleReceipt(recInput, receiptDigest); err != nil {
		return nil, false, err
	}
	if recInput.ProjectID != key.ProjectID ||
		recInput.TargetRef != key.TargetRef ||
		recInput.BaseCommit != key.BaseCommit ||
		recInput.CandidateCommit != key.CandidateCommit {
		return nil, false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonObservableInputsMismatch,
			"receipt transition identity does not match binding key",
			false,
			nil,
		)
	}

	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return nil, false, wrapStoreErr(err, "acquire binding store lock")
		}
		defer unlock()
		if err := s.reloadMainLocked(); err != nil {
			return nil, false, wrapStoreErr(err, "reload binding store")
		}
	}

	s.mu.RLock()
	if existing, ok := s.bindings[kStr]; ok {
		s.mu.RUnlock()
		if existing.ReceiptDigest == receiptDigest {
			out := cloneBinding(existing)
			return &out, false, nil
		}
		return nil, false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonReceiptAlreadyBound,
			fmt.Sprintf("slot already bound to digest %q, rejecting %q", existing.ReceiptDigest, receiptDigest),
			false,
			nil,
		)
	}
	nextBindings := make(map[string]BindingRecord, len(s.bindings)+1)
	for k, v := range s.bindings {
		nextBindings[k] = cloneBinding(v)
	}
	rec := BindingRecord{
		Key:           key,
		ReceiptDigest: receiptDigest,
		Receipt:       cloneReceipt(*recInput),
		BoundAt:       time.Now().UTC(),
	}
	nextBindings[kStr] = cloneBinding(rec)

	nextEvals := cloneEvaluationsMap(s.legacyEvaluations)
	nextReserved := cloneReservationMap(s.reservedWaivers)
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	nextMeta := cloneConsumedMetaMap(s.consumedWaiverMeta)
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextReserved, nextConsumed, nextMeta); err != nil {
			return nil, false, wrapStoreErr(err, "persist binding store")
		}
	}

	s.mu.Lock()
	s.bindings = nextBindings
	s.mu.Unlock()

	out := cloneBinding(rec)
	return &out, true, nil
}

// ReserveBindingAndWaivers implements Phase 1 of the unified 2-phase one-use waiver
// lifecycle (R47, R50): under cross-process Flock it creates the write-once eligible
// binding for (project, ref, B, C) AND exclusively reserves every waiver in waiverIDs
// for (key, receiptDigest) WITHOUT marking them consumed until publication succeeds.
// Concurrent or subsequent transitions attempting to reuse a consumed or reserved
// waiver are rejected fail-closed with ReasonWaiverAlreadyConsumed.
// Re-invoking with the exact same (key, receiptDigest) returns created=false idempotently.
func (s *BindingStore) ReserveBindingAndWaivers(key oath.ReceiptBindingKey, recInput *oath.AdmissionReceipt, receiptDigest string, waiverIDs []string) (*BindingRecord, bool, error) {
	if key.ProjectID == "" || key.TargetRef == "" || key.BaseCommit == "" || key.CandidateCommit == "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "binding key fields must be non-empty", false, nil)
	}
	if err := validateEligibleReceipt(recInput, receiptDigest); err != nil {
		return nil, false, err
	}
	if recInput.ProjectID != key.ProjectID ||
		recInput.TargetRef != key.TargetRef ||
		recInput.BaseCommit != key.BaseCommit ||
		recInput.CandidateCommit != key.CandidateCommit {
		return nil, false, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonObservableInputsMismatch,
			"receipt transition identity does not match binding key",
			false,
			nil,
		)
	}

	cleanedWaivers, err := normalizeWaiverIDs(waiverIDs)
	if err != nil {
		return nil, false, err
	}

	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return nil, false, wrapStoreErr(err, "acquire binding store lock")
		}
		defer unlock()
		if err := s.reloadMainLocked(); err != nil {
			return nil, false, wrapStoreErr(err, "reload binding store")
		}
	}

	now := time.Now().UTC()

	s.mu.RLock()
	if existing, ok := s.bindings[kStr]; ok {
		if existing.ReceiptDigest != receiptDigest {
			s.mu.RUnlock()
			return nil, false, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonReceiptAlreadyBound,
				fmt.Sprintf("slot already bound to digest %q, rejecting %q", existing.ReceiptDigest, receiptDigest),
				false,
				nil,
			)
		}
		// Idempotent retry for the exact same (key, receiptDigest):
		// NEVER allow re-reserving or re-publishing an already-consumed one-use waiver (P0-3)!
		// If the transition already landed and consumed its waiver, recovery goes through ReconcileAfterCrash.
		needPersist := false
		nextReserved := cloneReservationMap(s.reservedWaivers)
		for _, wid := range cleanedWaivers {
			if s.consumedWaivers[wid] {
				s.mu.RUnlock()
				return nil, false, oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonWaiverAlreadyConsumed,
					fmt.Sprintf("one-use waiver %q has already been consumed", wid),
					false,
					nil,
				)
			}
			if resv, reserved := s.reservedWaivers[wid]; reserved {
				if resv.BindingKey != kStr || resv.ReceiptDigest != receiptDigest {
					s.mu.RUnlock()
					return nil, false, oath.NewGateError(
						oath.StatusPolicyViolation,
						oath.ReasonWaiverAlreadyConsumed,
						fmt.Sprintf("one-use waiver %q is exclusively reserved by another transition", wid),
						false,
						nil,
					)
				}
				continue
			}
			nextReserved[wid] = WaiverReservation{
				BindingKey:    kStr,
				ReceiptDigest: receiptDigest,
				ReservedAt:    now,
			}
			needPersist = true
		}
		nextBindings := cloneBindingsMap(s.bindings)
		nextEvals := cloneEvaluationsMap(s.legacyEvaluations)
		nextConsumed := cloneBoolMap(s.consumedWaivers)
		nextMeta := cloneConsumedMetaMap(s.consumedWaiverMeta)
		out := cloneBinding(existing)
		s.mu.RUnlock()

		if needPersist {
			if s.path != "" {
				if err := persistBindingStore(s.path, nextBindings, nextEvals, nextReserved, nextConsumed, nextMeta); err != nil {
					return nil, false, wrapStoreErr(err, "persist binding store reservation")
				}
			}
			s.mu.Lock()
			s.reservedWaivers = nextReserved
			s.mu.Unlock()
		}
		return &out, false, nil
	}

	for _, wid := range cleanedWaivers {
		if s.consumedWaivers[wid] {
			s.mu.RUnlock()
			return nil, false, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonWaiverAlreadyConsumed,
				fmt.Sprintf("one-use waiver %q has already been consumed", wid),
				false,
				nil,
			)
		}
		if resv, reserved := s.reservedWaivers[wid]; reserved && (resv.BindingKey != kStr || resv.ReceiptDigest != receiptDigest) {
			s.mu.RUnlock()
			return nil, false, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonWaiverAlreadyConsumed,
				fmt.Sprintf("one-use waiver %q is exclusively reserved by an in-flight transition", wid),
				false,
				nil,
			)
		}
	}

	nextBindings := cloneBindingsMap(s.bindings)
	rec := BindingRecord{
		Key:           key,
		ReceiptDigest: receiptDigest,
		Receipt:       cloneReceipt(*recInput),
		BoundAt:       now,
	}
	nextBindings[kStr] = cloneBinding(rec)

	nextEvals := cloneEvaluationsMap(s.legacyEvaluations)
	nextReserved := cloneReservationMap(s.reservedWaivers)
	for _, wid := range cleanedWaivers {
		nextReserved[wid] = WaiverReservation{
			BindingKey:    kStr,
			ReceiptDigest: receiptDigest,
			ReservedAt:    now,
		}
	}
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	nextMeta := cloneConsumedMetaMap(s.consumedWaiverMeta)
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextReserved, nextConsumed, nextMeta); err != nil {
			return nil, false, wrapStoreErr(err, "persist binding store")
		}
	}

	s.mu.Lock()
	s.bindings = nextBindings
	s.reservedWaivers = nextReserved
	s.mu.Unlock()

	out := cloneBinding(rec)
	return &out, true, nil
}

// CommitWaiversConsumed implements Phase 2a of the unified 2-phase one-use waiver
// lifecycle (R47, R50): strictly after confirmed transition publication (or crash
// reconciliation confirming C landed), atomically moves waiverIDs from reserved
// to durably consumed under cross-process Flock with transition attribution.
func (s *BindingStore) CommitWaiversConsumed(key oath.ReceiptBindingKey, receiptDigest string, waiverIDs []string) error {
	cleanedWaivers, err := normalizeWaiverIDs(waiverIDs)
	if err != nil {
		return err
	}
	if len(cleanedWaivers) == 0 {
		return nil
	}
	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return wrapStoreErr(err, "acquire binding store lock")
		}
		defer unlock()
		if err := s.reloadMainLocked(); err != nil {
			return wrapStoreErr(err, "reload binding store")
		}
	}

	now := time.Now().UTC()
	s.mu.RLock()
	nextBindings := cloneBindingsMap(s.bindings)
	nextEvals := cloneEvaluationsMap(s.legacyEvaluations)
	nextReserved := cloneReservationMap(s.reservedWaivers)
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	nextMeta := cloneConsumedMetaMap(s.consumedWaiverMeta)
	changed := false
	for _, wid := range cleanedWaivers {
		if resv, ok := nextReserved[wid]; ok {
			if resv.BindingKey != kStr || resv.ReceiptDigest != receiptDigest {
				s.mu.RUnlock()
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonWaiverAlreadyConsumed,
					fmt.Sprintf("cannot commit waiver %q reserved by a different transition", wid),
					false,
					nil,
				)
			}
			delete(nextReserved, wid)
			changed = true
		}
		if !nextConsumed[wid] {
			nextConsumed[wid] = true
			nextMeta[wid] = ConsumedWaiverRecord{
				BindingKey:    kStr,
				ReceiptDigest: receiptDigest,
				ConsumedAt:    now,
			}
			changed = true
		} else if _, hasMeta := nextMeta[wid]; !hasMeta {
			nextMeta[wid] = ConsumedWaiverRecord{
				BindingKey:    kStr,
				ReceiptDigest: receiptDigest,
				ConsumedAt:    now,
			}
			changed = true
		}
	}
	s.mu.RUnlock()

	if !changed {
		return nil
	}
	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextReserved, nextConsumed, nextMeta); err != nil {
			return wrapStoreErr(err, "persist committed waivers")
		}
	}

	s.mu.Lock()
	s.reservedWaivers = nextReserved
	s.consumedWaivers = nextConsumed
	s.consumedWaiverMeta = nextMeta
	s.mu.Unlock()
	return nil
}

// ReleaseWaiverReservations implements Phase 2b of the unified 2-phase waiver
// lifecycle: releases in-flight reservations owned by (key, receiptDigest) ONLY
// when the ref update has been proven NOT to have landed (and never un-consumes
// an already-consumed waiver).
func (s *BindingStore) ReleaseWaiverReservations(key oath.ReceiptBindingKey, receiptDigest string, waiverIDs []string) error {
	cleanedWaivers, err := normalizeWaiverIDs(waiverIDs)
	if err != nil {
		return err
	}
	if len(cleanedWaivers) == 0 {
		return nil
	}
	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return wrapStoreErr(err, "acquire binding store lock")
		}
		defer unlock()
		if err := s.reloadMainLocked(); err != nil {
			return wrapStoreErr(err, "reload binding store")
		}
	}

	s.mu.RLock()
	nextBindings := cloneBindingsMap(s.bindings)
	nextEvals := cloneEvaluationsMap(s.legacyEvaluations)
	nextReserved := cloneReservationMap(s.reservedWaivers)
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	nextMeta := cloneConsumedMetaMap(s.consumedWaiverMeta)
	changed := false
	for _, wid := range cleanedWaivers {
		if nextConsumed[wid] {
			continue
		}
		if resv, ok := nextReserved[wid]; ok && resv.BindingKey == kStr && resv.ReceiptDigest == receiptDigest {
			delete(nextReserved, wid)
			changed = true
		}
	}
	s.mu.RUnlock()

	if !changed {
		return nil
	}
	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextReserved, nextConsumed, nextMeta); err != nil {
			return wrapStoreErr(err, "persist released waiver reservations")
		}
	}

	s.mu.Lock()
	s.reservedWaivers = nextReserved
	s.mu.Unlock()
	return nil
}

// BindEligibleWithWaivers preserves backward compatibility by executing both
// ReserveBindingAndWaivers and CommitWaiversConsumed atomically. Production
// publishers should prefer the explicit 2-phase ReserveBindingAndWaivers ->
// ref update -> CommitWaiversConsumed flow (R47, R50).
func (s *BindingStore) BindEligibleWithWaivers(key oath.ReceiptBindingKey, recInput *oath.AdmissionReceipt, receiptDigest string, waiverIDs []string) (*BindingRecord, bool, error) {
	rec, created, err := s.ReserveBindingAndWaivers(key, recInput, receiptDigest, waiverIDs)
	if err != nil {
		return nil, false, err
	}
	if err := s.CommitWaiversConsumed(key, receiptDigest, waiverIDs); err != nil {
		return nil, false, err
	}
	return rec, created, nil
}

func normalizeWaiverIDs(waiverIDs []string) ([]string, error) {
	cleaned := make([]string, 0, len(waiverIDs))
	seen := make(map[string]bool, len(waiverIDs))
	for _, rawID := range waiverIDs {
		wid := strings.TrimSpace(rawID)
		if wid == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiverID must not be empty", false, nil)
		}
		if !seen[wid] {
			seen[wid] = true
			cleaned = append(cleaned, wid)
		}
	}
	return cleaned, nil
}

// LookupBinding returns the write-once eligible binding for key, if present.
func (s *BindingStore) LookupBinding(key oath.ReceiptBindingKey) (*BindingRecord, bool) {
	s.refreshMainForRead()
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.bindings[BindingKeyString(key)]
	if !ok {
		return nil, false
	}
	out := cloneBinding(rec)
	return &out, true
}

// RecordEvaluation appends an intermediate/blocked GateEvaluation to protected
// history without consuming the write-once eligible publication binding (R43, R52).
// Defense-in-depth R52 sanitization strips sensitive paths/details on policy violations
// and enforces allowlisted reason codes before persisting.
func (s *BindingStore) RecordEvaluation(eval *oath.GateEvaluation) error {
	if eval == nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "evaluation must not be nil", false, nil)
	}
	if eval.Status == oath.StatusEligible || eval.Status == oath.StatusLanded {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "eligible/landed decisions must use AdmissionReceipt and BindEligible", false, nil)
	}
	if strings.TrimSpace(eval.ProjectID) == "" ||
		strings.TrimSpace(eval.TargetRef) == "" ||
		strings.TrimSpace(eval.BaseCommit) == "" ||
		strings.TrimSpace(eval.CandidateCommit) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "evaluation transition identity (project, ref, base, candidate) must be non-empty", false, nil)
	}
	sanitized := receipt.SanitizeGateEvaluation(cloneEvaluation(*eval))
	if strings.TrimSpace(sanitized.EvalID) == "" {
		sum := sha256.Sum256([]byte(sanitized.ProjectID + "|" + sanitized.TargetRef + "|" + sanitized.BaseCommit + "|" + sanitized.CandidateCommit + "|" + string(sanitized.Status) + "|" + sanitized.ReasonCode + "|" + sanitized.EvaluatedAt.UTC().Format(time.RFC3339Nano)))
		sanitized.EvalID = "eval-" + hex.EncodeToString(sum[:12])
	}
	key := oath.ReceiptBindingKey{
		ProjectID:       sanitized.ProjectID,
		TargetRef:       sanitized.TargetRef,
		BaseCommit:      sanitized.BaseCommit,
		CandidateCommit: sanitized.CandidateCommit,
	}
	kStr := BindingKeyString(key)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return wrapStoreErr(err, "acquire binding store lock")
		}
		defer unlock()
		if err := checkNoSymlinkAncestors(s.path); err != nil {
			return wrapStoreErr(err, "validate binding store path")
		}
		needInitMain := false
		if fi, lErr := os.Lstat(s.path); lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink binding store %q", s.path), false, nil)
			}
			if !fi.Mode().IsRegular() {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("binding store %q must be a regular file", s.path), false, nil)
			}
		} else if errors.Is(lErr, os.ErrNotExist) {
			needInitMain = true
		} else {
			return wrapStoreErr(lErr, "stat binding store")
		}
		// O(1) append-only NDJSON journal write (avoids O(N^2) rewrite of binding-store.json).
		if err := appendEvaluationJournalLine(s.path, sanitized); err != nil {
			return wrapStoreErr(err, "append evaluation history journal")
		}
		if needInitMain {
			if err := persistBindingStore(s.path, map[string]BindingRecord{}, map[string][]oath.GateEvaluation{}, nil, nil, nil); err != nil {
				return wrapStoreErr(err, "initialize binding store")
			}
		}
	}

	s.mu.Lock()
	s.evaluations[kStr] = append(s.evaluations[kStr], cloneEvaluation(sanitized))
	s.mu.Unlock()
	return nil
}

// MarkWaiverConsumed durably records a waiverID as consumed (P0-12 / P1-11).
func (s *BindingStore) MarkWaiverConsumed(waiverID string) error {
	wid := strings.TrimSpace(waiverID)
	if wid == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, "waiverID must not be empty", false, nil)
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.path != "" {
		unlock, err := lockFileExclusive(s.path + ".lock")
		if err != nil {
			return wrapStoreErr(err, "acquire binding store lock")
		}
		defer unlock()
		if err := s.reloadMainLocked(); err != nil {
			return wrapStoreErr(err, "reload binding store")
		}
	}

	s.mu.RLock()
	if s.consumedWaivers[wid] {
		s.mu.RUnlock()
		return nil
	}
	nextBindings := make(map[string]BindingRecord, len(s.bindings))
	for k, v := range s.bindings {
		nextBindings[k] = cloneBinding(v)
	}
	nextEvals := cloneEvaluationsMap(s.legacyEvaluations)
	nextReserved := cloneReservationMap(s.reservedWaivers)
	delete(nextReserved, wid)
	nextConsumed := cloneBoolMap(s.consumedWaivers)
	nextConsumed[wid] = true
	nextMeta := cloneConsumedMetaMap(s.consumedWaiverMeta)
	nextMeta[wid] = ConsumedWaiverRecord{ConsumedAt: time.Now().UTC()}
	s.mu.RUnlock()

	if s.path != "" {
		if err := persistBindingStore(s.path, nextBindings, nextEvals, nextReserved, nextConsumed, nextMeta); err != nil {
			return wrapStoreErr(err, "persist consumed waivers")
		}
	}

	s.mu.Lock()
	s.reservedWaivers = nextReserved
	s.consumedWaivers = nextConsumed
	s.consumedWaiverMeta = nextMeta
	s.mu.Unlock()
	return nil
}

// IsWaiverConsumed reports whether waiverID has been durably consumed.
func (s *BindingStore) IsWaiverConsumed(waiverID string) bool {
	s.refreshMainForRead()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.consumedWaivers[strings.TrimSpace(waiverID)]
}

// IsWaiverReserved reports whether waiverID is currently exclusively reserved
// by an in-flight bound transition awaiting publication confirmation.
func (s *BindingStore) IsWaiverReserved(waiverID string) (WaiverReservation, bool) {
	s.refreshMainForRead()
	s.mu.RLock()
	defer s.mu.RUnlock()
	resv, ok := s.reservedWaivers[strings.TrimSpace(waiverID)]
	return resv, ok
}

// LoadedConsumedWaivers returns a cloned snapshot of the consumed waiver IDs
// already loaded in memory (e.g., immediately after NewBindingStore) without
// triggering a redundant disk read or lock acquisition.
func (s *BindingStore) LoadedConsumedWaivers() map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneBoolMap(s.consumedWaivers)
}

// ConsumedWaivers returns a cloned map of all durably consumed waiver IDs,
// refreshing compact main binding-store.json state without scanning .evals.jsonl.
func (s *BindingStore) ConsumedWaivers() map[string]bool {
	s.refreshMainForRead()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneBoolMap(s.consumedWaivers)
}

// EvaluationsFor returns a cloned history of intermediate evaluations for key.
func (s *BindingStore) EvaluationsFor(key oath.ReceiptBindingKey) []oath.GateEvaluation {
	s.refreshWithJournalForRead()
	s.mu.RLock()
	defer s.mu.RUnlock()
	evs := s.evaluations[BindingKeyString(key)]
	if len(evs) == 0 {
		return nil
	}
	out := make([]oath.GateEvaluation, len(evs))
	for i, ev := range evs {
		out[i] = cloneEvaluation(ev)
	}
	return out
}

// AllEvaluations returns cloned copies of all persisted non-eligible GateEvaluations
// across every transition, sorted chronologically by EvaluatedAt (R43).
func (s *BindingStore) AllEvaluations() []oath.GateEvaluation {
	s.refreshWithJournalForRead()
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []oath.GateEvaluation
	for _, evs := range s.evaluations {
		for _, ev := range evs {
			out = append(out, receipt.SanitizeGateEvaluation(cloneEvaluation(ev)))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].EvaluatedAt.Equal(out[j].EvaluatedAt) {
			return out[i].EvaluatedAt.Before(out[j].EvaluatedAt)
		}
		if out[i].EvalID != out[j].EvalID {
			return out[i].EvalID < out[j].EvalID
		}
		return out[i].CandidateCommit < out[j].CandidateCommit
	})
	return out
}

// AllBindings returns cloned copies of all write-once eligible receipt bindings,
// sorted chronologically by BoundAt.
func (s *BindingStore) AllBindings() []BindingRecord {
	s.refreshMainForRead()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BindingRecord, 0, len(s.bindings))
	for _, b := range s.bindings {
		out = append(out, cloneBinding(b))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].BoundAt.Equal(out[j].BoundAt) {
			return out[i].BoundAt.Before(out[j].BoundAt)
		}
		return out[i].ReceiptDigest < out[j].ReceiptDigest
	})
	return out
}

func cloneReceipt(r oath.AdmissionReceipt) oath.AdmissionReceipt {
	raw, err := json.Marshal(r)
	if err != nil {
		return r
	}
	var cp oath.AdmissionReceipt
	if err := json.Unmarshal(raw, &cp); err != nil {
		return r
	}
	return cp
}

func cloneBinding(b BindingRecord) BindingRecord {
	cp := b
	cp.Receipt = cloneReceipt(b.Receipt)
	return cp
}

func cloneEvaluation(ev oath.GateEvaluation) oath.GateEvaluation {
	raw, err := json.Marshal(ev)
	if err != nil {
		return ev
	}
	var cp oath.GateEvaluation
	if err := json.Unmarshal(raw, &cp); err != nil {
		return ev
	}
	return cp
}

func cloneEvaluationsMap(m map[string][]oath.GateEvaluation) map[string][]oath.GateEvaluation {
	out := make(map[string][]oath.GateEvaluation, len(m)+1)
	for k, v := range m {
		cp := make([]oath.GateEvaluation, len(v))
		for i, ev := range v {
			cp[i] = cloneEvaluation(ev)
		}
		out[k] = cp
	}
	return out
}

func cloneBindingsMap(m map[string]BindingRecord) map[string]BindingRecord {
	out := make(map[string]BindingRecord, len(m)+1)
	for k, v := range m {
		out[k] = cloneBinding(v)
	}
	return out
}

func cloneReservationMap(m map[string]WaiverReservation) map[string]WaiverReservation {
	out := make(map[string]WaiverReservation, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneBoolMap(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m)+1)
	for k, v := range m {
		if v {
			out[k] = true
		}
	}
	return out
}

func cloneConsumedMetaMap(m map[string]ConsumedWaiverRecord) map[string]ConsumedWaiverRecord {
	out := make(map[string]ConsumedWaiverRecord, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

func persistBindingStore(path string, bindings map[string]BindingRecord, evaluations map[string][]oath.GateEvaluation, reservedWaivers map[string]WaiverReservation, consumedWaivers map[string]bool, consumedWaiverMeta map[string]ConsumedWaiverRecord) error {
	// Ensure deterministic map ordering isn't required by JSON consumers; sort is cosmetic here.
	keys := make([]string, 0, len(bindings))
	for k := range bindings {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ps := persistedBindingStore{
		SchemaVersion:      bindingStoreSchemaVersion,
		Bindings:           bindings,
		Evaluations:        evaluations,
		ReservedWaivers:    reservedWaivers,
		ConsumedWaivers:    consumedWaivers,
		ConsumedWaiverMeta: consumedWaiverMeta,
	}
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600)
}

func lockFileShared(lockPath string) (func(), error) {
	if err := checkNoSymlinkAncestors(lockPath); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(lockPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink lock path %q", lockPath), false, nil)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink lock path %q", lockPath), false, err)
		}
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func lockFileExclusive(lockPath string) (func(), error) {
	if err := checkNoSymlinkAncestors(lockPath); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(lockPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink lock path %q", lockPath), false, nil)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink lock path %q", lockPath), false, err)
		}
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := checkNoSymlinkAncestors(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink target path %q", path), false, nil)
	}
	tmp, err := os.CreateTemp(dir, ".oath-publish-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
