package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Code000-211/oath/pkg/oath"
)

const schemaVersionAudit = "oath.audit/v1"

// policyViolationReasonCodes always strip CaseID, Path, and Counterexample
// regardless of the hidden boolean (P1-14, R52).
var policyViolationReasonCodes = map[string]bool{
	oath.ReasonPolicyViolation:            true,
	oath.ReasonProhibitedControlMutation:  true,
	oath.ReasonEscapingSymlinkOrCollision: true,
	oath.ReasonZoneAmbiguous:              true,
	oath.ReasonDuplicateJSONKey:           true,
	oath.ReasonCacheIsolationViolation:    true,
	oath.ReasonInvalidSignatureOrSchema:   true,
	oath.ReasonMissingExecutionErrorField: true,
	oath.ReasonSubjectKindMismatch:        true,
	oath.ReasonSpecTrackedDetachedClash:   true,
	oath.ReasonHardFloorViolation:         true,
	oath.ReasonCrossJobImportUnsupported:  true,
}

var (
	ansiOSCRegexp    = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiCSIRegexp    = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	ansiOtherRegexp  = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	scriptTagRegexp  = regexp.MustCompile(`(?is)<\s*(script|style)\b[^>]*>.*?<\s*/\s*(script|style)\s*>`)
	htmlTagRegexp    = regexp.MustCompile(`(?s)<[^>]+>`)
	mdImageRegexp    = regexp.MustCompile(`!\[([^\]]*)\]\([^)]*\)`)
	mdLinkRegexp     = regexp.MustCompile(`\[([^\]]+)\]\([^)]*\)`)
	mdFenceRegexp    = regexp.MustCompile("```+")
	execSchemeRegexp = regexp.MustCompile(`(?i)\b(?:javascript|vbscript|data)\s*:`)
	shellSubRegexp   = regexp.MustCompile(`\$\([^)]*\)`)
)

// SanitizePeerFinding enforces allowlisted public reason codes (R52, P1-14, P2-02).
// For any policy-violation reason code or hidden == true, it strips all case/path/counterexample
// details. For permitted non-secret findings, it removes ANSI/control sequences,
// markup, backticks, and executable patterns iteratively to fixed-point and truncates cleanly to <= 4096 bytes.
func SanitizePeerFinding(f oath.DiagnosticFinding, hidden bool) oath.DiagnosticFinding {
	code := oath.SafeReasonCode(f.ReasonCode)
	if hidden || policyViolationReasonCodes[code] {
		return oath.DiagnosticFinding{
			ReasonCode: code,
			Retryable:  f.Retryable,
		}
	}

	return oath.DiagnosticFinding{
		ReasonCode:     code,
		CaseID:         truncateUTF8(stripControlsAndANSI(f.CaseID, false), 512),
		Path:           truncateUTF8(stripControlsAndANSI(f.Path, false), 512),
		Retryable:      f.Retryable,
		Counterexample: truncateUTF8(sanitizeCounterexample(f.Counterexample), oath.MaxPeerWitnessBytes),
	}
}

// BuildAuditRecord computes the SHA-256 integrity digest and exact byte size
// over the full raw input, then returns an immutable AuditRecord and a bounded
// defensive copy of stored bytes (truncated cleanly if maxBytes >= 0 and len(raw) > maxBytes).
func BuildAuditRecord(raw []byte, maxBytes int, reasonCode, retentionPolicy string) (*oath.AuditRecord, []byte) {
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])

	truncated := false
	storedLen := len(raw)
	if maxBytes >= 0 && len(raw) > maxBytes {
		storedLen = maxBytes
		truncated = true
	}
	stored := make([]byte, storedLen)
	copy(stored, raw[:storedLen])

	rec := &oath.AuditRecord{
		SchemaVersion:   schemaVersionAudit,
		AuditID:         "audit-" + digest[:16],
		IntegrityDigest: digest,
		ByteSize:        oath.Counter(len(raw)),
		Truncated:       truncated,
		RetentionPolicy: retentionPolicy,
		ReasonCode:      oath.SafeReasonCode(reasonCode),
		CreatedAt:       time.Now().UTC(),
	}
	return rec, stored
}

func sanitizeCounterexample(s string) string {
	if s == "" {
		return ""
	}
	s = stripControlsAndANSI(s, true)
	for pass := 0; pass < 8; pass++ {
		prev := s
		s = scriptTagRegexp.ReplaceAllString(s, "")
		s = mdImageRegexp.ReplaceAllString(s, "$1")
		s = mdLinkRegexp.ReplaceAllString(s, "$1")
		s = mdFenceRegexp.ReplaceAllString(s, "")
		s = htmlTagRegexp.ReplaceAllString(s, "")
		s = execSchemeRegexp.ReplaceAllString(s, "")
		s = shellSubRegexp.ReplaceAllString(s, "")
		s = strings.ReplaceAll(s, "`", "")
		if s == prev {
			break
		}
	}
	return strings.TrimSpace(s)
}

func stripControlsAndANSI(s string, keepNewlineTab bool) string {
	if s == "" {
		return ""
	}
	s = ansiOSCRegexp.ReplaceAllString(s, "")
	s = ansiCSIRegexp.ReplaceAllString(s, "")
	s = ansiOtherRegexp.ReplaceAllString(s, "")

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if keepNewlineTab && (r == '\n' || r == '\t') {
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
