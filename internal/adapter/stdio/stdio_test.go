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
