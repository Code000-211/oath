package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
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

func TestAuditStoreAndGateEvaluationSanitization_R52(t *testing.T) {
	base := t.TempDir()
	auditDir := filepath.Join(base, "private", "audit")

	// 1. Roundtrip write + read in nested auto-created 0700 directory.
	raw := []byte("secret_path=/etc/shadow\nraw diagnostic line 2\n")
	rec, err := WriteAuditEntry(auditDir, raw, DefaultMaxAuditBytes, oath.ReasonPolicyViolation, DefaultAuditRetention)
	if err != nil {
		t.Fatalf("WriteAuditEntry failed: %v", err)
	}
	auditID, ok := AuditIDFromDigest(rec.IntegrityDigest)
	if !ok || auditID != rec.AuditID {
		t.Fatalf("AuditIDFromDigest(%q) = (%q, %v), want %q", rec.IntegrityDigest, auditID, ok, rec.AuditID)
	}
	dirInfo, err := os.Lstat(auditDir)
	if err != nil {
		t.Fatalf("stat auditDir: %v", err)
	}
	if dirInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("expected owner-only auditDir perms, got %04o", dirInfo.Mode().Perm())
	}
	metaInfo, err := os.Lstat(filepath.Join(auditDir, auditID+".meta.json"))
	if err != nil || metaInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 meta file, got err=%v mode=%04o", err, metaInfo.Mode().Perm())
	}
	gotRec, gotBlob, err := ReadAuditRecord(auditDir, auditID)
	if err != nil {
		t.Fatalf("ReadAuditRecord failed: %v", err)
	}
	if gotRec.IntegrityDigest != rec.IntegrityDigest || string(gotBlob) != string(raw) {
		t.Fatalf("roundtrip mismatch: gotRec=%+v gotBlob=%q", gotRec, string(gotBlob))
	}

	// 2. Truncated entry keeps full SHA-256 IntegrityDigest and exact ByteSize.
	bigRaw := []byte(strings.Repeat("SENSITIVE_LOG_0123456789", 20))
	wantSum := sha256.Sum256(bigRaw)
	wantHex := hex.EncodeToString(wantSum[:])
	truncRec, err := WriteAuditEntry(auditDir, bigRaw, 32, oath.ReasonRequiredCaseFailed, "30d")
	if err != nil {
		t.Fatalf("WriteAuditEntry truncated failed: %v", err)
	}
	if !truncRec.Truncated || truncRec.IntegrityDigest != wantHex || truncRec.ByteSize != oath.Counter(len(bigRaw)) {
		t.Fatalf("unexpected truncated record: %+v", truncRec)
	}
	_, truncBlob, err := ReadAuditRecord(auditDir, truncRec.AuditID)
	if err != nil || len(truncBlob) != 32 {
		t.Fatalf("ReadAuditRecord truncated failed: len=%d err=%v", len(truncBlob), err)
	}

	// 3. Integrity tamper detection on untruncated blob AND truncated blob (P2-P1-2).
	blobPath := filepath.Join(auditDir, auditID+".blob")
	tampered := append([]byte(nil), raw...)
	tampered[0] ^= 0xff
	if err := os.WriteFile(blobPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadAuditRecord(auditDir, auditID); err == nil {
		t.Fatal("expected ReadAuditRecord to reject tampered blob")
	}
	// Forged truncated blob of exact same length (32 bytes) and shorter length (1 byte) MUST both fail closed!
	truncBlobPath := filepath.Join(auditDir, truncRec.AuditID+".blob")
	if err := os.WriteFile(truncBlobPath, []byte(strings.Repeat("X", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadAuditRecord(auditDir, truncRec.AuditID); err == nil {
		t.Fatal("P2-P1-2 REGRESSION: expected ReadAuditRecord to reject same-length forged truncated blob")
	}
	if err := os.WriteFile(truncBlobPath, []byte("X"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadAuditRecord(auditDir, truncRec.AuditID); err == nil {
		t.Fatal("P2-P1-2 REGRESSION: expected ReadAuditRecord to reject shortened forged truncated blob")
	}
	if err := os.WriteFile(truncBlobPath, bigRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadAuditRecord(auditDir, truncRec.AuditID); err == nil {
		t.Fatal("expected ReadAuditRecord to reject oversized truncated blob")
	}

	// 4. Reject invalid/traversal audit IDs.
	for _, badID := range []string{"../etc/passwd", "audit-short", "audit-0123456789ABCDEF", "other-0123456789abcdef"} {
		if _, _, err := ReadAuditRecord(auditDir, badID); err == nil {
			t.Fatalf("expected ReadAuditRecord to reject bad auditID %q", badID)
		}
	}

	// 5. Reject symlinked audit directory, symlinked parent, and permissive 0755/0777 dirs.
	targetDir := t.TempDir()
	symDir := filepath.Join(base, "sym-audit")
	if err := os.Symlink(targetDir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAuditDirPath(symDir); err == nil {
		t.Fatal("expected ValidateAuditDirPath to reject symlink dir")
	}
	if _, err := WriteAuditEntry(symDir, raw, 1024, oath.ReasonPolicyViolation, "30d"); err == nil {
		t.Fatal("expected WriteAuditEntry to reject symlink dir")
	}
	if err := ValidateAuditDirPath(filepath.Join(symDir, "nested")); err == nil {
		t.Fatal("expected ValidateAuditDirPath to reject symlink parent")
	}
	// P2-P0-1: Deep symlinked ancestor MUST be rejected even when sub/ already exists with 0700 or leaf is new!
	realSub := filepath.Join(targetDir, "sub")
	if err := os.Mkdir(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAuditDirPath(filepath.Join(symDir, "sub")); err == nil {
		t.Fatal("P2-P0-1 REGRESSION: expected ValidateAuditDirPath to reject existing subdir behind symlinked ancestor")
	}
	if _, err := WriteAuditEntry(filepath.Join(symDir, "sub"), raw, 1024, oath.ReasonPolicyViolation, "30d"); err == nil {
		t.Fatal("P2-P0-1 REGRESSION: expected WriteAuditEntry to reject existing subdir behind symlinked ancestor")
	}
	if _, err := WriteAuditEntry(filepath.Join(symDir, "sub", "new_leaf"), raw, 1024, oath.ReasonPolicyViolation, "30d"); err == nil {
		t.Fatal("P2-P0-1 REGRESSION: expected WriteAuditEntry to reject new leaf behind symlinked ancestor")
	}
	if _, statErr := os.Stat(filepath.Join(realSub, "new_leaf")); !os.IsNotExist(statErr) {
		t.Fatal("P2-P0-1 REGRESSION: WriteAuditEntry created new_leaf inside symlinked ancestor target!")
	}
	// P2-P2-1: Non-policy-violation CaseID and Path must also strip HTML/Markdown/backticks/$(...).
	xssFinding := SanitizePeerFinding(oath.DiagnosticFinding{
		ReasonCode: oath.ReasonRequiredCaseFailed,
		CaseID:     `TestA<img src=x onerror=alert(1)>$(whoami)` + "`id`",
		Path:       `pkg/[click](javascript:alert(1))/foo.go`,
	}, false)
	for _, bad := range []string{"<img", "onerror", "$(whoami)", "`", "javascript:"} {
		if strings.Contains(xssFinding.CaseID, bad) || strings.Contains(xssFinding.Path, bad) {
			t.Fatalf("P2-P2-1 REGRESSION: CaseID/Path leaked %q: %+v", bad, xssFinding)
		}
	}
	permDir := filepath.Join(base, "perm-0755")
	if err := os.Mkdir(permDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(permDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAuditDirPath(permDir); err == nil {
		t.Fatal("expected ValidateAuditDirPath to reject 0755 group/world-readable dir")
	}
	if _, err := WriteAuditEntry(permDir, raw, 1024, oath.ReasonPolicyViolation, "30d"); err == nil {
		t.Fatal("expected WriteAuditEntry to reject 0755 dir")
	}

	// 6. SanitizeGateEvaluation strips all identifying fields on StatusPolicyViolation
	//    and on policy-violation reason codes, while preserving valid AuditRecordDigest.
	dirtyPV := oath.GateEvaluation{
		Status:            oath.StatusPolicyViolation,
		ReasonCode:        "unlisted_secret_code",
		AuditRecordDigest: rec.IntegrityDigest,
		Findings: []oath.DiagnosticFinding{{
			ReasonCode:     oath.ReasonProhibitedControlMutation,
			CaseID:         "secret-case",
			Path:           ".oath/secret-control",
			Counterexample: "TOKEN=supersecret",
		}},
		OpenObligations: []oath.OpenObligation{{
			ID:         "ob-secret",
			Kind:       "control",
			ReasonCode: oath.ReasonPolicyViolation,
			Detail:     "leaked detail /etc/shadow",
		}},
		OpenDecisions: []oath.OpenDecision{{
			ID:         "dec-secret",
			Kind:       "exception",
			Summary:    "secret summary",
			Scope:      ".oath/internal",
			ReasonCode: oath.ReasonPolicyViolation,
		}},
	}
	cleanPV := SanitizeGateEvaluation(dirtyPV)
	if cleanPV.ReasonCode != oath.ReasonPolicyViolation {
		t.Fatalf("expected allowlisted policy_violation reason, got %q", cleanPV.ReasonCode)
	}
	if cleanPV.AuditRecordDigest != rec.IntegrityDigest {
		t.Fatalf("valid AuditRecordDigest was altered: %q", cleanPV.AuditRecordDigest)
	}
	if cleanPV.Findings[0].CaseID != "" || cleanPV.Findings[0].Path != "" || cleanPV.Findings[0].Counterexample != "" {
		t.Fatalf("policy_violation finding leaked fields: %+v", cleanPV.Findings[0])
	}
	if cleanPV.OpenObligations[0].ID != "" || cleanPV.OpenObligations[0].Detail != "" {
		t.Fatalf("policy_violation obligation leaked fields: %+v", cleanPV.OpenObligations[0])
	}
	if cleanPV.OpenDecisions[0].ID != "" || cleanPV.OpenDecisions[0].Summary != "" || cleanPV.OpenDecisions[0].Scope != "" {
		t.Fatalf("policy_violation decision leaked fields: %+v", cleanPV.OpenDecisions[0])
	}

	// Non-hex AuditRecordDigest must be dropped; benign non-violation finding sanitized.
	dirtyFail := oath.GateEvaluation{
		Status:            oath.StatusFailed,
		ReasonCode:        oath.ReasonRequiredCaseFailed,
		AuditRecordDigest: "../../not-a-sha256",
		OpenObligations: []oath.OpenObligation{
			{ID: "TestBad", Kind: "case", ReasonCode: oath.ReasonRequiredCaseFailed, Detail: "<script>alert(1)</script>expected 2"},
			{ID: "secret-ctl", Kind: "control", ReasonCode: oath.ReasonProhibitedControlMutation, Detail: "must be stripped"},
		},
	}
	cleanFail := SanitizeGateEvaluation(dirtyFail)
	if cleanFail.AuditRecordDigest != "" {
		t.Fatalf("expected invalid AuditRecordDigest to be cleared, got %q", cleanFail.AuditRecordDigest)
	}
	if strings.Contains(cleanFail.OpenObligations[0].Detail, "<script>") || !strings.Contains(cleanFail.OpenObligations[0].Detail, "expected 2") {
		t.Fatalf("unexpected sanitized non-violation detail: %+v", cleanFail.OpenObligations[0])
	}
	if cleanFail.OpenObligations[1].ID != "" || cleanFail.OpenObligations[1].Detail != "" {
		t.Fatalf("policy-violation reason inside failed eval leaked details: %+v", cleanFail.OpenObligations[1])
	}
}
