package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Code000-211/oath/pkg/oath"
)

// DefaultMaxAuditBytes caps stored raw audit blob bytes per entry (1 MiB).
// IntegrityDigest and ByteSize are always computed over the complete raw input
// BEFORE bounded truncation (R52).
const (
	DefaultMaxAuditBytes      = 1 << 20
	DefaultAuditRetention     = "90d"
	maxAuditMetaFileBytes     = 64 * 1024
	maxAuditReadBlobHardLimit = 16 << 20
)

// WriteAuditEntry quarantines raw sensitive diagnostics and logs strictly inside
// auditDir (separate from public GateEvaluation and BindingStore history per R52).
// It enforces private 0700 directory / 0600 file permissions and fails closed on
// symlinks or group/world-writable directories before creating or writing anything.
func WriteAuditEntry(auditDir string, raw []byte, maxBytes int, reasonCode, retentionPolicy string) (*oath.AuditRecord, error) {
	dir, err := ensurePrivateAuditDir(auditDir)
	if err != nil {
		return nil, err
	}
	if maxBytes < 0 {
		maxBytes = DefaultMaxAuditBytes
	}
	if strings.TrimSpace(retentionPolicy) == "" {
		retentionPolicy = DefaultAuditRetention
	}

	rec, stored := BuildAuditRecord(raw, maxBytes, reasonCode, retentionPolicy)
	if !isValidAuditID(rec.AuditID) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid generated audit ID %q", rec.AuditID), false, nil)
	}

	metaBytes, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "marshal audit record", false, err)
	}
	metaBytes = append(metaBytes, '\n')

	blobPath := filepath.Join(dir, rec.AuditID+".blob")
	metaPath := filepath.Join(dir, rec.AuditID+".meta.json")
	if err := writeAuditFileAtomic(blobPath, stored); err != nil {
		return nil, err
	}
	if err := writeAuditFileAtomic(metaPath, metaBytes); err != nil {
		return nil, err
	}
	return rec, nil
}

// ReadAuditRecord reads and integrity-checks a quarantined AuditRecord and its
// bounded raw blob strictly from auditDir (for authorized auditor inspection only).
func ReadAuditRecord(auditDir, auditID string) (*oath.AuditRecord, []byte, error) {
	if !isValidAuditID(auditID) {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid audit_id %q", auditID), false, nil)
	}
	dir, err := verifyExistingPrivateAuditDir(auditDir)
	if err != nil {
		return nil, nil, err
	}

	metaPath := filepath.Join(dir, auditID+".meta.json")
	blobPath := filepath.Join(dir, auditID+".blob")

	metaRaw, err := readAuditFileNoFollow(metaPath, maxAuditMetaFileBytes)
	if err != nil {
		return nil, nil, err
	}
	var rec oath.AuditRecord
	if err := DecodeStrictJSON(metaRaw, &rec); err != nil {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("decode audit metadata %q: %v", auditID, err), false, err)
	}
	if rec.AuditID != auditID || rec.SchemaVersion != schemaVersionAudit || !isLowerHexSHA256(rec.IntegrityDigest) || rec.AuditID != "audit-"+rec.IntegrityDigest[:16] {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("audit metadata mismatch for %q", auditID), false, nil)
	}

	blobRaw, err := readAuditFileNoFollow(blobPath, maxAuditReadBlobHardLimit)
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(blobRaw)
	gotDigest := hex.EncodeToString(sum[:])
	if !rec.Truncated {
		if gotDigest != rec.IntegrityDigest || oath.Counter(len(blobRaw)) != rec.ByteSize {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("audit blob integrity mismatch for %q", auditID), false, nil)
		}
		if rec.StoredDigest != "" && (rec.StoredDigest != rec.IntegrityDigest || rec.StoredByteSize != rec.ByteSize) {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("audit stored digest metadata mismatch for %q", auditID), false, nil)
		}
	} else {
		// P2-P1-2: Truncated blobs MUST still pass full SHA-256 content + byte-length verification!
		if !isLowerHexSHA256(rec.StoredDigest) {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("truncated audit metadata %q missing valid stored_digest", auditID), false, nil)
		}
		if rec.StoredByteSize >= rec.ByteSize || oath.Counter(len(blobRaw)) != rec.StoredByteSize || gotDigest != rec.StoredDigest {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("truncated audit blob integrity mismatch for %q", auditID), false, nil)
		}
	}
	return &rec, blobRaw, nil
}

// checkAuditPathAncestors walks EVERY component from filesystem root down to the
// deepest existing component of absPath via os.Lstat, failing closed on any
// symlinked ancestor/target, non-directory ancestor, or non-sticky world-writable
// parent directory (P2-P0-1).
func checkAuditPathAncestors(absPath string) error {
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
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat audit path component %q: %v", cur, err), false, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink component %q in audit path", cur), false, nil)
		}
		isLast := i == len(parts)-1
		if !isLast {
			if !info.IsDir() {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("ancestor %q of audit directory is not a directory", cur), false, nil)
			}
			if info.Mode().Perm()&0o002 != 0 && info.Mode()&os.ModeSticky == 0 {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("ancestor %q of audit directory is world-writable without sticky bit (mode %04o)", cur, info.Mode().Perm()), false, nil)
			}
		}
	}
	return nil
}

// ValidateAuditDirPath verifies that EVERY existing component of auditDir (from
// root down to auditDir) is a non-symlink directory, that ancestors are not
// world-writable without sticky bit, and that an existing auditDir has owner-only
// permissions (mode & 0o077 == 0) without creating any directories on disk (R52, P2-P0-1).
func ValidateAuditDirPath(auditDir string) error {
	trimmed := strings.TrimSpace(auditDir)
	if trimmed == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "audit directory must be non-empty", false, nil)
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("resolve audit dir %q: %v", auditDir, err), false, err)
	}
	if err := checkAuditPathAncestors(absDir); err != nil {
		return err
	}
	if info, lErr := os.Lstat(absDir); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink audit directory %q", absDir), false, nil)
		}
		if !info.IsDir() {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("audit path %q is not a directory", absDir), false, nil)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("audit directory %q must be owner-only 0700 (mode %04o)", absDir, info.Mode().Perm()), false, nil)
		}
		return nil
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat audit directory %q: %v", absDir, lErr), false, lErr)
	}
	return nil
}

func isValidAuditID(id string) bool {
	if !strings.HasPrefix(id, "audit-") {
		return false
	}
	hexPart := id[len("audit-"):]
	if len(hexPart) != 16 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func ensurePrivateAuditDir(auditDir string) (string, error) {
	trimmed := strings.TrimSpace(auditDir)
	if trimmed == "" {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "audit directory must be non-empty", false, nil)
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("resolve audit dir %q: %v", auditDir, err), false, err)
	}
	if err := checkAuditPathAncestors(absDir); err != nil {
		return "", err
	}

	// Inspect every existing ancestor/component from parent down to absDir before creating.
	if info, lErr := os.Lstat(absDir); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink audit directory %q", absDir), false, nil)
		}
		if !info.IsDir() {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("audit path %q is not a directory", absDir), false, nil)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("audit directory %q must be owner-only 0700 (mode %04o)", absDir, info.Mode().Perm()), false, nil)
		}
		return absDir, nil
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat audit directory %q: %v", absDir, lErr), false, lErr)
	}

	// Walk missing tail components creating each strictly with 0700 without following symlinks.
	var missing []string
	cur := absDir
	for {
		info, lErr := os.Lstat(cur)
		if lErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink parent %q of audit directory", cur), false, nil)
			}
			if !info.IsDir() {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("parent %q of audit directory is not a directory", cur), false, nil)
			}
			break
		}
		if !errors.Is(lErr, os.ErrNotExist) {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat parent %q of audit directory: %v", cur, lErr), false, lErr)
		}
		missing = append(missing, filepath.Base(cur))
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(missing) - 1; i >= 0; i-- {
		cur = filepath.Join(cur, missing[i])
		if mkErr := os.Mkdir(cur, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("create audit directory %q: %v", cur, mkErr), false, mkErr)
		}
		info, lErr := os.Lstat(cur)
		if lErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("created audit directory %q failed safety verification", cur), false, lErr)
		}
	}
	return absDir, nil
}

func verifyExistingPrivateAuditDir(auditDir string) (string, error) {
	trimmed := strings.TrimSpace(auditDir)
	if trimmed == "" {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "audit directory must be non-empty", false, nil)
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("resolve audit dir %q: %v", auditDir, err), false, err)
	}
	if err := checkAuditPathAncestors(absDir); err != nil {
		return "", err
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat audit dir %q: %v", absDir, err), false, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("audit directory %q must be a real non-symlink directory", absDir), false, nil)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("audit directory %q must be owner-only 0700 (mode %04o)", absDir, info.Mode().Perm()), false, nil)
	}
	return absDir, nil
}

func writeAuditFileAtomic(path string, data []byte) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink audit file %q", path), false, nil)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".oath-audit-*.tmp")
	if err != nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("create temp audit file: %v", err), true, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("chmod temp audit file: %v", err), false, err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("write temp audit file: %v", err), true, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("sync temp audit file: %v", err), true, err)
	}
	if err := tmp.Close(); err != nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("close temp audit file: %v", err), true, err)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink audit target %q", path), false, nil)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("rename temp audit file: %v", err), true, err)
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func readAuditFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("stat audit file %q: %v", path, err), false, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("audit file %q must be a regular non-symlink file", path), false, nil)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("refusing symlink audit file %q", path), false, err)
		}
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("open audit file %q: %v", path, err), false, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, fmt.Sprintf("read audit file %q: %v", path, err), false, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("audit file %q exceeds %d-byte limit", path, maxBytes), false, nil)
	}
	return data, nil
}

func isSafePrivateJSONFilename(name string) bool {
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." || !strings.HasSuffix(name, ".json") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

// WritePrivateJSONFile atomically writes a 0600 JSON file inside a verified
// owner-only 0700 directory (root-down symlink-free, non-sticky world-writable
// ancestor rejection) for R52/R62 private state such as verified outcome caches.
func WritePrivateJSONFile(dir, filename string, data []byte) error {
	if !isSafePrivateJSONFilename(filename) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid private filename %q", filename), false, nil)
	}
	safeDir, err := ensurePrivateAuditDir(dir)
	if err != nil {
		return err
	}
	return writeAuditFileAtomic(filepath.Join(safeDir, filename), data)
}

// ReadPrivateJSONFile reads a regular non-symlink JSON file from an existing
// verified owner-only 0700 directory using O_NOFOLLOW (R52/R62).
// Returns os.ErrNotExist when either the directory or file does not yet exist.
func ReadPrivateJSONFile(dir, filename string, maxBytes int64) ([]byte, error) {
	if !isSafePrivateJSONFilename(filename) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid private filename %q", filename), false, nil)
	}
	if err := ValidateAuditDirPath(dir); err != nil {
		return nil, err
	}
	absDir, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("resolve private dir %q: %v", dir, err), false, err)
	}
	if _, lErr := os.Lstat(absDir); errors.Is(lErr, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	safeDir, err := verifyExistingPrivateAuditDir(absDir)
	if err != nil {
		return nil, err
	}
	target := filepath.Join(safeDir, filename)
	if _, lErr := os.Lstat(target); errors.Is(lErr, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	return readAuditFileNoFollow(target, maxBytes)
}
