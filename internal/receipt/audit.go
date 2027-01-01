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
		CaseID:         truncateUTF8(sanitizeSingleLine(f.CaseID), 512),
		Path:           truncateUTF8(sanitizeSingleLine(f.Path), 512),
		Retryable:      f.Retryable,
		Counterexample: truncateUTF8(sanitizeCounterexample(f.Counterexample), oath.MaxPeerWitnessBytes),
	}
}

// BuildAuditRecord computes the SHA-256 integrity digest and exact byte size
// over the full raw input, then returns an immutable AuditRecord (also carrying
// StoredDigest and StoredByteSize over the exact persisted bytes) and a bounded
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

	storedDigest := digest
	if truncated {
		storedSum := sha256.Sum256(stored)
		storedDigest = hex.EncodeToString(storedSum[:])
	}

	return &oath.AuditRecord{
		SchemaVersion:   schemaVersionAudit,
		AuditID:         "audit-" + digest[:16],
		IntegrityDigest: digest,
		ByteSize:        oath.Counter(len(raw)),
		StoredDigest:    storedDigest,
		StoredByteSize:  oath.Counter(len(stored)),
		Truncated:       truncated,
		RetentionPolicy: retentionPolicy,
		ReasonCode:      oath.SafeReasonCode(reasonCode),
		CreatedAt:       time.Now().UTC(),
	}, stored
}

// AuditIDFromDigest derives the canonical audit ID ("audit-<16-hex>") from a
// 64-char lowercase hex SHA-256 AuditRecordDigest (R52).
func AuditIDFromDigest(digest string) (string, bool) {
	if !isLowerHexSHA256(digest) {
		return "", false
	}
	return "audit-" + digest[:16], true
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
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

// SanitizeGateEvaluation enforces R52 separation on a GateEvaluation before
// writing it to durable protected history (BindingStore) or public output
// (--out-eval, oath history): allowlisted reason codes only, peer-sanitized
// findings/obligations/decisions, valid hex-only AuditRecordDigest, and
// complete stripping of identifying details on policy violations.
func SanitizeGateEvaluation(ev oath.GateEvaluation) oath.GateEvaluation {
	cp := ev
	if strings.TrimSpace(cp.SchemaVersion) == "" {
		cp.SchemaVersion = oath.SchemaVersionGateEvaluation
	}
	if cp.EvaluatedAt.IsZero() {
		cp.EvaluatedAt = time.Now().UTC()
	}
	cp.ReasonCode = oath.SafeReasonCode(cp.ReasonCode)
	if !isLowerHexSHA256(cp.AuditRecordDigest) {
		cp.AuditRecordDigest = ""
	}
	if len(ev.ExistingOutcomeDigests) > 0 {
		cp.ExistingOutcomeDigests = append([]string(nil), ev.ExistingOutcomeDigests...)
	} else {
		cp.ExistingOutcomeDigests = nil
	}

	isViolation := cp.Status == oath.StatusPolicyViolation || policyViolationReasonCodes[cp.ReasonCode]

	if len(ev.Findings) > 0 {
		clean := make([]oath.DiagnosticFinding, 0, len(ev.Findings))
		for _, f := range ev.Findings {
			clean = append(clean, SanitizePeerFinding(f, isViolation))
		}
		cp.Findings = clean
	} else {
		cp.Findings = nil
	}

	if len(ev.OpenObligations) > 0 {
		cleanObs := make([]oath.OpenObligation, 0, len(ev.OpenObligations))
		for _, ob := range ev.OpenObligations {
			safeRC := oath.SafeReasonCode(ob.ReasonCode)
			if isViolation || policyViolationReasonCodes[safeRC] {
				cleanObs = append(cleanObs, oath.OpenObligation{
					Kind:       truncateUTF8(stripControlsAndANSI(ob.Kind, false), 64),
					ReasonCode: safeRC,
				})
				continue
			}
			san := SanitizePeerFinding(oath.DiagnosticFinding{
				ReasonCode:     safeRC,
				CaseID:         ob.ID,
				Counterexample: ob.Detail,
			}, false)
			cleanObs = append(cleanObs, oath.OpenObligation{
				ID:         san.CaseID,
				Kind:       truncateUTF8(stripControlsAndANSI(ob.Kind, false), 64),
				ReasonCode: san.ReasonCode,
				Detail:     truncateUTF8(san.Counterexample, 512),
			})
		}
		cp.OpenObligations = cleanObs
	} else {
		cp.OpenObligations = nil
	}

	if len(ev.OpenDecisions) > 0 {
		cleanDecs := make([]oath.OpenDecision, 0, len(ev.OpenDecisions))
		for _, dec := range ev.OpenDecisions {
			safeRC := oath.SafeReasonCode(dec.ReasonCode)
			if isViolation || policyViolationReasonCodes[safeRC] {
				cleanDecs = append(cleanDecs, oath.OpenDecision{
					Kind:       truncateUTF8(stripControlsAndANSI(dec.Kind, false), 64),
					ReasonCode: safeRC,
				})
				continue
			}
			san := SanitizePeerFinding(oath.DiagnosticFinding{
				ReasonCode:     safeRC,
				CaseID:         dec.ID,
				Path:           dec.Scope,
				Counterexample: dec.Summary,
			}, false)
			cleanDecs = append(cleanDecs, oath.OpenDecision{
				ID:         san.CaseID,
				Kind:       truncateUTF8(stripControlsAndANSI(dec.Kind, false), 64),
				Summary:    truncateUTF8(san.Counterexample, 512),
				Scope:      truncateUTF8(san.Path, 512),
				ReasonCode: san.ReasonCode,
			})
		}
		cp.OpenDecisions = cleanDecs
	} else {
		cp.OpenDecisions = nil
	}
	return cp
}

func sanitizeSingleLine(s string) string {
	return sanitizeText(s, false)
}

func sanitizeCounterexample(s string) string {
	return sanitizeText(s, true)
}

func sanitizeText(s string, keepNewlineTab bool) string {
	if s == "" {
		return ""
	}
	s = stripControlsAndANSI(s, keepNewlineTab)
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
