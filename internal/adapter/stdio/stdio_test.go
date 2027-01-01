package stdio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

func writeMockVerifier(t *testing.T, dir, name, scriptBody string) (path, shaHex string) {
	t.Helper()
	p := filepath.Join(dir, name)
	content := []byte("#!/usr/bin/env python3\n" + scriptBody + "\n")
	if err := os.WriteFile(p, content, 0o755); err != nil {
		t.Fatalf("write mock verifier: %v", err)
	}
	sum := sha256.Sum256(content)
	return p, hex.EncodeToString(sum[:])
}

func TestExecuteValidProtocolAndMinimalEnv(t *testing.T) {
	dir := t.TempDir()
	script := `
import json, os, sys
req = json.loads(sys.stdin.read())
assert req["schema_version"] == "oath.adapter.stdio/v1"
assert os.environ.get("GOTOOLCHAIN") == "local"
assert "LD_PRELOAD" not in os.environ
resp = {
    "schema_version": "oath.adapter.stdio/v1",
    "run_id": req["run_id"],
    "evidence_kind": "external_blackbox",
    "domain_verdict": "pass",
    "execution_error": None,
    "complete": True,
    "cases": [
        {
            "id": "ext/case_1",
            "package": "ext",
            "test": "case_1",
            "leaf": "case_1",
            "purpose": req["purpose"],
            "status": "pass",
            "duration_ms": "12",
            "terminal_count": "1",
            "platform": req["platform"],
            "independent": True
        },
        {
            "id": "ext/case_2",
            "package": "ext",
            "test": "case_2",
            "leaf": "case_2",
            "purpose": req["purpose"],
            "status": "pass",
            "duration_ms": "5",
            "terminal_count": "1",
            "platform": req["platform"],
            "independent": True
        }
    ]
}
sys.stdout.write(json.dumps(resp))
`
	binPath, digest := writeMockVerifier(t, dir, "ok_verifier.py", script)
	res, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:          binPath,
		ExpectedSHA256:      digest,
		AllowedEnv:          map[string]string{"PATH": "/usr/local/go/bin:/usr/bin:/bin"},
		Timeout:             5 * time.Second,
		IndependentObserver: true,
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-001",
		Platform:      "linux/amd64",
		Purpose:       "acceptance",
		ExpectedCases: []string{"ext/case_1", "ext/case_2"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v (stderr=%s)", err, string(res.RawStderr))
	}
	if !res.StreamValid || res.TimedOut || res.Truncated {
		t.Fatalf("unexpected result flags: valid=%v timeout=%v trunc=%v", res.StreamValid, res.TimedOut, res.Truncated)
	}
	if res.BinarySHA256 != digest {
		t.Fatalf("binary digest mismatch: got %s want %s", res.BinarySHA256, digest)
	}
	if len(res.ObservedCases) != 2 {
		t.Fatalf("expected 2 cases, got %d", len(res.ObservedCases))
	}
}

func TestExecuteDigestMismatchAndSymlinkRejected(t *testing.T) {
	dir := t.TempDir()
	binPath, _ := writeMockVerifier(t, dir, "v.py", "import sys; sys.exit(0)")

	wrongDigest := strings.Repeat("a", 64)
	_, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     binPath,
		ExpectedSHA256: wrongDigest,
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-bad-digest",
	})
	if err == nil {
		t.Fatalf("expected digest mismatch error")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonInvalidSignatureOrSchema {
		t.Fatalf("expected invalid_signature_or_schema, got %v", err)
	}

	// Symlink launcher rejected.
	linkPath := filepath.Join(dir, "v_link.py")
	if err := os.Symlink(binPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	_, digest := writeMockVerifier(t, dir, "v2.py", "import sys; sys.exit(0)")
	_, err = NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     linkPath,
		ExpectedSHA256: digest,
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-symlink",
	})
	if err == nil {
		t.Fatalf("expected symlink launcher rejection")
	}
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonEscapingSymlinkOrCollision {
		t.Fatalf("expected escaping_symlink_or_collision, got %v", err)
	}
}

func TestExecuteRejectsAggregateCountOnlyAndMissingEvidenceKind(t *testing.T) {
	dir := t.TempDir()
	aggScript := `
import json, sys
req = json.loads(sys.stdin.read())
sys.stdout.write(json.dumps({
    "schema_version": "oath.adapter.stdio/v1",
    "run_id": req["run_id"],
    "evidence_kind": "external_blackbox",
    "domain_verdict": "pass",
    "execution_error": None,
    "complete": True,
    "passed_count": "2"
}))
`
	binPath, digest := writeMockVerifier(t, dir, "agg_only.py", aggScript)
	res, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     binPath,
		ExpectedSHA256: digest,
		Timeout:        5 * time.Second,
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-agg",
		ExpectedCases: []string{"ext/a", "ext/b"},
	})
	if err == nil || res.StreamValid {
		t.Fatalf("expected aggregate-count-only response to be rejected")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonRequiredCaseMissing {
		t.Fatalf("expected required_case_missing, got %v", err)
	}

	// Missing evidence_kind rejected.
	noKind := `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"","domain_verdict":"pass","execution_error":null,"complete":true}`
	if _, _, err := ValidateResponse([]byte(noKind), Request{SchemaVersion: SchemaVersion, RunID: "r1"}, true); err == nil {
		t.Fatalf("expected empty evidence_kind rejection")
	}

	// Missing explicit execution_error rejected (absence != null).
	noErrField := `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","complete":true}`
	if _, _, err := ValidateResponse([]byte(noErrField), Request{SchemaVersion: SchemaVersion, RunID: "r1"}, true); err == nil {
		t.Fatalf("expected missing execution_error rejection")
	} else if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonMissingExecutionErrorField {
		t.Fatalf("expected missing_execution_error_field, got %v", err)
	}

	// Duplicate JSON key rejected.
	dupKey := `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","domain_verdict":"pass","execution_error":null,"complete":true}`
	if _, _, err := ValidateResponse([]byte(dupKey), Request{SchemaVersion: SchemaVersion, RunID: "r1"}, true); err == nil {
		t.Fatalf("expected duplicate JSON key rejection")
	} else if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonDuplicateJSONKey {
		t.Fatalf("expected duplicate_json_key, got %v", err)
	}
}

func TestExecuteTruncationAndTimeout(t *testing.T) {
	dir := t.TempDir()

	// Oversized stdout -> Truncated=true, StreamTruncated error.
	bigScript := `
import sys
sys.stdout.write("A" * 4096)
`
	bigBin, bigDigest := writeMockVerifier(t, dir, "big.py", bigScript)
	res, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     bigBin,
		ExpectedSHA256: bigDigest,
		MaxStdoutBytes: 512,
		Timeout:        5 * time.Second,
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-trunc",
	})
	if err == nil || !res.Truncated || res.StreamValid {
		t.Fatalf("expected truncation failure, got truncated=%v valid=%v err=%v", res.Truncated, res.StreamValid, err)
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonStreamTruncated {
		t.Fatalf("expected stream_truncated, got %v", err)
	}

	// Timeout -> TimedOut=true.
	slowScript := `
import time
time.sleep(5)
`
	slowBin, slowDigest := writeMockVerifier(t, dir, "slow.py", slowScript)
	res, err = NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     slowBin,
		ExpectedSHA256: slowDigest,
		Timeout:        150 * time.Millisecond,
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-timeout",
	})
	if err == nil || !res.TimedOut || res.StreamValid {
		t.Fatalf("expected timeout failure, got timedOut=%v valid=%v err=%v", res.TimedOut, res.StreamValid, err)
	}
}

func TestExecuteBlocksBlockedEnvOverride(t *testing.T) {
	dir := t.TempDir()
	binPath, digest := writeMockVerifier(t, dir, "env.py", "import sys; sys.exit(0)")
	_, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     binPath,
		ExpectedSHA256: digest,
		EnvOverrides:   map[string]string{"LD_PRELOAD": "/evil.so"},
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-env",
	})
	if err == nil {
		t.Fatalf("expected LD_PRELOAD override to be blocked")
	}
}

func TestValidateResponseNonZeroExitConflict(t *testing.T) {
	dir := t.TempDir()
	rawResp, _ := json.Marshal(map[string]any{
		"schema_version":  SchemaVersion,
		"run_id":          "run-exit1",
		"evidence_kind":   "blackbox",
		"domain_verdict":  "pass",
		"execution_error": nil,
		"complete":        true,
	})
	script := "import sys; sys.stdout.write(" + stringLiteral(string(rawResp)) + "); sys.exit(1)"
	binPath, digest := writeMockVerifier(t, dir, "exit1.py", script)
	res, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     binPath,
		ExpectedSHA256: digest,
		Timeout:        5 * time.Second,
	}, Request{
		SchemaVersion: SchemaVersion,
		RunID:         "run-exit1",
	})
	if err == nil || res.StreamValid {
		t.Fatalf("expected exit=1 with domain_verdict=pass to fail closed")
	}
}

func stringLiteral(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// Regression tests for P0-16, P0-17, P0-18, P2-03.
func TestVerifyAndStageRejectsSymlinkParentAndCleansUp(t *testing.T) {
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	binPath, digest := writeMockVerifier(t, realDir, "v.py", "import sys; sys.exit(0)")

	symDir := filepath.Join(dir, "sym")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	_, err := VerifyBinaryDigest(filepath.Join(symDir, "v.py"), digest)
	if err == nil {
		t.Fatal("expected symlinked parent directory rejected")
	}

	staged, stageDir, gotDigest, err := verifyAndStageBinary(binPath, digest)
	if err != nil {
		t.Fatalf("verifyAndStageBinary failed: %v", err)
	}
	defer os.RemoveAll(stageDir)
	if gotDigest != digest {
		t.Fatalf("digest mismatch: got %s want %s", gotDigest, digest)
	}
	dInfo, err := os.Stat(stageDir)
	if err != nil || dInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected stageDir perm 0700, got %v err=%v", dInfo.Mode().Perm(), err)
	}
	fInfo, err := os.Stat(staged)
	if err != nil || fInfo.Mode().Perm() != 0o500 {
		t.Fatalf("expected staged binary perm 0500, got %v err=%v", fInfo.Mode().Perm(), err)
	}
	// Staged binary must remain intact even if the original file is overwritten.
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho PWNED\n"), 0o755); err != nil {
		t.Fatalf("overwrite original: %v", err)
	}
	raw, err := os.ReadFile(staged)
	if err != nil || strings.Contains(string(raw), "PWNED") {
		t.Fatalf("staged copy must be isolated from post-verify mutation: err=%v", err)
	}
}

func TestValidateResponseP017Hardening(t *testing.T) {
	req := Request{SchemaVersion: SchemaVersion, RunID: "r1"}
	cases := map[string]string{
		"bogus_status": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"bogus","terminal_count":"1"}]}`,
		"pass_with_fail_case": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"fail","terminal_count":"1"}]}`,
		"pass_with_skip_case": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"skip","terminal_count":"1"}]}`,
		"pass_with_zero_cases": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[]}`,
		"passed_count_mismatch": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"passed_count":"2","cases":[{"id":"ext/a","status":"pass","terminal_count":"1"}]}`,
		"failed_count_mismatch": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"failed_count":"0","cases":[{"id":"ext/a","status":"fail","terminal_count":"1"}]}`,
		"skipped_count_mismatch": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"skipped_count":"2","cases":[{"id":"ext/a","status":"skip","terminal_count":"1"}]}`,
		"claim_missing_case": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"pass","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"pass","terminal_count":"1"}],"case_claim_links":[{"case_id":"ext/missing","claim_id":"C1","event_id":"e1","satisfied":true}]}`,
		"claim_satisfied_on_fail": `{"schema_version":"oath.adapter.stdio/v1","run_id":"r1","evidence_kind":"blackbox","domain_verdict":"fail","execution_error":null,"complete":true,"cases":[{"id":"ext/a","status":"fail","terminal_count":"1"}],"case_claim_links":[{"case_id":"ext/a","claim_id":"C1","event_id":"e1","satisfied":true}]}`,
	}
	for name, raw := range cases {
		if _, _, err := ValidateResponse([]byte(raw), req, true); err == nil {
			t.Fatalf("%s: expected rejection, got nil", name)
		}
	}
}

func TestExecuteBlocksAllowedEnvAndSymlinkWorkDirAndStderrTrunc(t *testing.T) {
	dir := t.TempDir()
	binPath, digest := writeMockVerifier(t, dir, "v.py", "import sys; sys.stderr.write('E' * 2048); sys.exit(0)")

	// P0-18: blocked env var in AllowedEnv MUST fail closed.
	for _, k := range []string{"LD_PRELOAD", "PYTHONPATH", "RUSTFLAGS"} {
		_, err := NewAdapter().Execute(context.Background(), LauncherConfig{
			BinaryPath:     binPath,
			ExpectedSHA256: digest,
			AllowedEnv:     map[string]string{k: "/evil"},
		}, Request{SchemaVersion: SchemaVersion, RunID: "r-allowed-blocked"})
		if err == nil {
			t.Fatalf("expected AllowedEnv key %s rejected", k)
		}
	}

	// P2-03: symlinked WorkDir rejected.
	realWD := filepath.Join(dir, "wd")
	if err := os.MkdirAll(realWD, 0o755); err != nil {
		t.Fatalf("mkdir wd: %v", err)
	}
	symWD := filepath.Join(dir, "wd_sym")
	if err := os.Symlink(realWD, symWD); err != nil {
		t.Fatalf("symlink wd: %v", err)
	}
	_, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     binPath,
		ExpectedSHA256: digest,
	}, Request{SchemaVersion: SchemaVersion, RunID: "r-sym-wd", WorkDir: symWD})
	if err == nil {
		t.Fatal("expected symlinked WorkDir rejected")
	}

	// P2-03: stderr truncation surfaced and fails closed.
	res, err := NewAdapter().Execute(context.Background(), LauncherConfig{
		BinaryPath:     binPath,
		ExpectedSHA256: digest,
		MaxStderrBytes: 128,
		Timeout:        5 * time.Second,
	}, Request{SchemaVersion: SchemaVersion, RunID: "r-stderr-trunc"})
	if err == nil || !res.Truncated || res.StreamValid {
		t.Fatalf("expected stderr truncation failure, got truncated=%v valid=%v err=%v", res.Truncated, res.StreamValid, err)
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonStreamTruncated {
		t.Fatalf("expected ReasonStreamTruncated, got %v", err)
	}

	// P2-03: boundedWriter race safety under -race.
	bw := &boundedWriter{limit: 64}
	done := make(chan struct{})
	for i := 0; i < 4; i++ {
		go func() {
			for j := 0; j < 20; j++ {
				_, _ = bw.Write([]byte("abcdef"))
				_ = bw.Bytes()
				_ = bw.Truncated()
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 4; i++ {
		<-done
	}
	if !bw.Truncated() {
		t.Fatal("expected boundedWriter truncated=true after exceeding limit")
	}
}
