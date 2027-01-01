package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Code000-211/oath/pkg/oath"
)

func TestSanitizePeerFinding(t *testing.T) {
	svc := NewService()

	// Hidden finding strips all identifying details.
	hid := svc.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonRequiredCaseFailed,
		CaseID:         "secret_case",
		Path:           "secret/file.go",
		Retryable:      false,
		Counterexample: "secret_input=42",
	}, true)
	if hid.ReasonCode != oath.ReasonRequiredCaseFailed || hid.CaseID != "" || hid.Path != "" || hid.Counterexample != "" {
		t.Fatalf("hidden finding leaked details: %+v", hid)
	}

	// policy_violation strips all identifying details even when hidden == false.
	pv := svc.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonPolicyViolation,
		CaseID:         "guard_test",
		Path:           "conftest.py",
		Counterexample: "injected code",
	}, false)
	if pv.ReasonCode != oath.ReasonPolicyViolation || pv.CaseID != "" || pv.Path != "" || pv.Counterexample != "" {
		t.Fatalf("policy_violation leaked details: %+v", pv)
	}

	// Unknown reason code is coerced to policy_violation and stripped.
	unk := svc.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     "custom_secret_leak",
		CaseID:         "c1",
		Counterexample: "secret",
	}, false)
	if unk.ReasonCode != oath.ReasonPolicyViolation || unk.CaseID != "" || unk.Counterexample != "" {
		t.Fatalf("unknown reason code leaked details: %+v", unk)
	}

	// Permitted non-secret finding strips ANSI, controls, HTML, script, markdown links/images/fences, javascript:, $(...).
	dirty := "\x1b[31mFAIL\x1b[0m \x00<script>alert(1)</script><b>bad</b> ![img](http://evil) [click](javascript:void(0)) ```sh\n$(whoami)\n``` x=1"
	clean := svc.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonRequiredCaseFailed,
		CaseID:         "TestSort\x1b[32m",
		Path:           "pkg/sort.go\x07",
		Counterexample: dirty,
	}, false)
	if clean.CaseID != "TestSort" || clean.Path != "pkg/sort.go" {
		t.Fatalf("unexpected cleaned case/path: %+v", clean)
	}
	for _, forbidden := range []string{"\x1b", "\x00", "<script", "alert(1)", "<b>", "javascript:", "```", "$(whoami)", "http://evil"} {
		if strings.Contains(clean.Counterexample, forbidden) {
			t.Errorf("sanitized counterexample still contains %q: %q", forbidden, clean.Counterexample)
		}
	}
	if !strings.Contains(clean.Counterexample, "x=1") {
		t.Errorf("expected benign content x=1 to survive sanitization: %q", clean.Counterexample)
	}

	// Truncation preserves UTF-8 validity and stays <= 4096 bytes.
	longEmoji := strings.Repeat("🔥", 2000) // 8000 bytes
	trunc := svc.SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode:     oath.ReasonRequiredCaseFailed,
		Counterexample: longEmoji,
	}, false)
	if len(trunc.Counterexample) > oath.MaxPeerWitnessBytes {
		t.Fatalf("truncated length %d exceeds %d", len(trunc.Counterexample), oath.MaxPeerWitnessBytes)
	}
	if !utf8.ValidString(trunc.Counterexample) {
		t.Fatal("truncated counterexample is invalid UTF-8")
	}
}

func TestBuildAuditRecord(t *testing.T) {
	raw := []byte(strings.Repeat("abcdef0123", 100)) // 1000 bytes
	wantSum := sha256.Sum256(raw)
	wantDigest := hex.EncodeToString(wantSum[:])

	svc := NewService()
	rec, stored := svc.BuildAuditRecord(raw, 256, "unknown_code_test", "30d")
	if rec.IntegrityDigest != wantDigest {
		t.Fatalf("IntegrityDigest = %s, want %s", rec.IntegrityDigest, wantDigest)
	}
	if rec.ByteSize != oath.Counter(len(raw)) {
		t.Fatalf("ByteSize = %d, want %d", rec.ByteSize, len(raw))
	}
	if !rec.Truncated {
		t.Fatal("expected Truncated == true")
	}
	if len(stored) != 256 {
		t.Fatalf("len(stored) = %d, want 256", len(stored))
	}
	if rec.ReasonCode != oath.ReasonPolicyViolation {
		t.Fatalf("expected non-allowlisted reason to map to policy_violation, got %q", rec.ReasonCode)
	}
	if rec.RetentionPolicy != "30d" {
		t.Fatalf("RetentionPolicy = %q, want 30d", rec.RetentionPolicy)
	}

	// Mutating raw must not mutate stored copy.
	raw[0] = 'Z'
	if stored[0] == 'Z' {
		t.Fatal("stored slice aliased raw input")
	}

	// Untruncated case.
	small := []byte("hello")
	rec2, stored2 := svc.BuildAuditRecord(small, 100, oath.ReasonBuildFailed, "7d")
	if rec2.Truncated || len(stored2) != 5 || rec2.ByteSize != 5 {
		t.Fatalf("unexpected untruncated audit record: %+v len=%d", rec2, len(stored2))
	}
}
