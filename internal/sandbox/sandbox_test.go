package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Sandbox Test",
		"GIT_AUTHOR_EMAIL=test@oath.dev",
		"GIT_COMMITTER_NAME=Sandbox Test",
		"GIT_COMMITTER_EMAIL=test@oath.dev",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func makeTestModuleRepo(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	repo := t.TempDir()
	runGitTest(t, repo, "init", "-b", "main")
	for rel, content := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
		runGitTest(t, repo, "add", "--", rel)
	}
	runGitTest(t, repo, "commit", "-m", "init module")
	oid := runGitTest(t, repo, "rev-parse", "HEAD")
	return repo, oid
}

func TestProbeTier2RealBwrap(t *testing.T) {
	ctx := context.Background()
	props, bwrapPath, err := ProbeTier2(ctx)
	if err != nil {
		t.Fatalf("ProbeTier2 failed: %v", err)
	}
	if bwrapPath != "/usr/bin/bwrap" && bwrapPath != "/bin/bwrap" {
		t.Fatalf("expected pinned bwrap path, got %q", bwrapPath)
	}
	if !props.VerifiedTier2() {
		t.Fatalf("expected full verified Tier-2 properties on this host, got %+v", props)
	}
}

func TestAttestRunCleanModuleVerifiedTier2AndDSSE(t *testing.T) {
	ctx := context.Background()
	launcher, props, err := NewTier2Launcher(ctx)
	if err != nil {
		t.Fatalf("NewTier2Launcher: %v", err)
	}
	if !props.VerifiedTier2() {
		t.Fatalf("expected VerifiedTier2, got %+v", props)
	}

	repo, commitOID := makeTestModuleRepo(t, map[string]string{
		"go.mod": "module example.com/cleanmod\n\ngo 1.24\n",
		"math.go": `package cleanmod

func Add(a, b int) int { return a + b }
`,
		"math_test.go": `package cleanmod

import "testing"

func TestAdd(t *testing.T) {
	t.Run("positive", func(t *testing.T) {
		if Add(2, 3) != 5 {
			t.Fatalf("unexpected sum")
		}
	})
	t.Run("zero", func(t *testing.T) {
		if Add(0, 7) != 7 {
			t.Fatalf("unexpected sum")
		}
	})
}
`,
	})

	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	_, keyID, err := receipt.ParseOpenSSHPublicKey(pubLine)
	if err != nil {
		t.Fatalf("ParseOpenSSHPublicKey: %v", err)
	}

	const salt = "salt-sandbox-test-v1"
	outcome, env, err := launcher.AttestRun(ctx, AttestConfig{
		Run: RunConfig{
			ProjectID: "github.com/example/cleanmod",
			RunID:     "run-clean-1",
			RepoDir:   repo,
			CommitOID: commitOID,
			Packages:  []string{"./..."},
			Platform:  runtime.GOOS + "/" + runtime.GOARCH,
			Profile:   "go-core",
			Purpose:   "contract",
			Group:     "grp-main",
			Timeout:   60 * time.Second,
		},
		Salt:       salt,
		TrustEpoch: 1,
		KeyID:      keyID,
		SigningKey: priv,
	})
	if err != nil {
		t.Fatalf("AttestRun: %v", err)
	}

	if outcome.ActualIsolationTier != oath.Tier2 {
		t.Fatalf("expected ActualIsolationTier=2, got %d (props=%+v)", outcome.ActualIsolationTier, outcome.ActualIsolationProps)
	}
	if !outcome.ActualIsolationProps.VerifiedTier2() {
		t.Fatalf("expected verified Tier-2 props, got %+v", outcome.ActualIsolationProps)
	}
	if outcome.DomainVerdict != oath.VerdictPass {
		t.Fatalf("expected DomainVerdict=pass, got %q (execErr=%+v cases=%+v)", outcome.DomainVerdict, outcome.ExecutionError, outcome.Implementation.ObservedCases)
	}
	if !outcome.ExecutionError.IsExplicitNull() {
		t.Fatalf("expected explicit null execution_error, got %+v", outcome.ExecutionError)
	}
	if outcome.ManifestDigest != outcome.Implementation.SourceManifest.Digest {
		t.Fatalf("manifest_digest mismatch: %s vs %s", outcome.ManifestDigest, outcome.Implementation.SourceManifest.Digest)
	}
	if !outcome.IndependentObserver || !outcome.Complete {
		t.Fatalf("expected IndependentObserver=true and Complete=true, got %v/%v", outcome.IndependentObserver, outcome.Complete)
	}

	// Verify DSSE envelope signature and ValidateVerifierOutcome strictly.
	allowed := []oath.SignerIdentity{
		{
			Principal: "ci-verifier@oath.dev",
			Role:      "verifier",
			PublicKey: pubLine,
			KeyID:     keyID,
		},
	}
	stmt, signer, err := receipt.VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, allowed, []string{"verifier"})
	if err != nil {
		t.Fatalf("VerifyEnvelope: %v", err)
	}
	if signer.Principal != "ci-verifier@oath.dev" {
		t.Fatalf("unexpected signer principal: %q", signer.Principal)
	}
	if len(stmt.Subject) != 1 || stmt.Subject[0].Digest["sha256"] != outcome.ManifestDigest {
		t.Fatalf("statement subject digest mismatch: %+v vs %s", stmt.Subject, outcome.ManifestDigest)
	}
	validated, err := receipt.ValidateVerifierOutcome(stmt.Predicate, salt, outcome.ObservableInputsDigest)
	if err != nil {
		t.Fatalf("ValidateVerifierOutcome: %v", err)
	}
	if len(validated.Implementation.ObservedCases) < 2 {
		t.Fatalf("expected subtest leaf cases observed, got %+v", validated.Implementation.ObservedCases)
	}
	raw, _ := json.Marshal(validated)
	if _, err := receipt.ValidateVerifierOutcome(raw, "wrong-salt", ""); err == nil {
		t.Fatalf("expected salt mismatch failure")
	}
}

func TestSandboxNetworkDeniedAndReadOnlyAndNoSigningKeyLeak(t *testing.T) {
	ctx := context.Background()
	launcher, _, err := NewTier2Launcher(ctx)
	if err != nil {
		t.Fatalf("NewTier2Launcher: %v", err)
	}

	// Place a real signing key file on the host AND set an ambient secret env var.
	secretDir := t.TempDir()
	secretKeyPath := filepath.Join(secretDir, "verifier_signing_key.pem")
	const secretMarker = "OATH-TOP-SECRET-SIGNING-KEY-MARKER-987654"
	if err := os.WriteFile(secretKeyPath, []byte(secretMarker), 0o600); err != nil {
		t.Fatalf("write secret key: %v", err)
	}
	t.Setenv("OATH_SIGNING_KEY_SECRET", secretMarker)
	t.Setenv("GITHUB_TOKEN", "ghp_secret_should_never_leak")

	_, priv, _, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}

	// Note: %s embeds host secretKeyPath as a literal path string inside the test
	// to prove the sandbox mount namespace does NOT expose host files!
	testSrc := `package iso

import (
	"net"
	"os"
	"testing"
	"time"
)

func TestNetworkDenied(t *testing.T) {
	conn, err := net.DialTimeout("tcp", "1.1.1.1:53", 500*time.Millisecond)
	if err == nil {
		conn.Close()
		t.Fatalf("SECURITY FAILURE: outbound TCP succeeded inside --unshare-net sandbox")
	}
}

func TestWorkDirReadOnly(t *testing.T) {
	if err := os.WriteFile("/work/tamper.txt", []byte("pwned"), 0o644); err == nil {
		t.Fatalf("SECURITY FAILURE: write to /work succeeded inside --ro-bind sandbox")
	}
	if err := os.WriteFile("/work/go.mod", []byte("pwned"), 0o644); err == nil {
		t.Fatalf("SECURITY FAILURE: overwrite /work/go.mod succeeded inside --ro-bind sandbox")
	}
}

func TestSigningKeyAbsentFromEnvAndFS(t *testing.T) {
	for _, k := range []string{"OATH_SIGNING_KEY_SECRET", "GITHUB_TOKEN", "SSH_AUTH_SOCK"} {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			t.Fatalf("SECURITY FAILURE: secret env var %s leaked into sandbox", k)
		}
	}
	if _, err := os.Stat("` + secretKeyPath + `"); err == nil {
		t.Fatalf("SECURITY FAILURE: host signing key file is visible inside sandbox")
	}
	if _, err := os.Stat("/root"); err == nil {
		t.Fatalf("SECURITY FAILURE: host /root is visible inside minimal sandbox")
	}
}
`
	repo, commitOID := makeTestModuleRepo(t, map[string]string{
		"go.mod":      "module example.com/iso\n\ngo 1.24\n",
		"iso_test.go": testSrc,
	})

	outcome, _, err := launcher.AttestRun(ctx, AttestConfig{
		Run: RunConfig{
			ProjectID: "github.com/example/iso",
			RunID:     "run-iso-1",
			RepoDir:   repo,
			CommitOID: commitOID,
			Packages:  []string{"./..."},
			Platform:  runtime.GOOS + "/" + runtime.GOARCH,
			Profile:   "go-core",
			Purpose:   "isolation-check",
			Group:     "grp-main",
			Timeout:   60 * time.Second,
		},
		Salt:       "salt-iso-v1",
		TrustEpoch: 1,
		KeyID:      "test-key",
		SigningKey: priv,
	})
	if err != nil {
		t.Fatalf("AttestRun: %v", err)
	}
	if outcome.DomainVerdict != oath.VerdictPass {
		t.Fatalf("isolation verification tests failed: verdict=%q execErr=%+v cases=%+v",
			outcome.DomainVerdict, outcome.ExecutionError, outcome.Implementation.ObservedCases)
	}
	if len(outcome.Implementation.ObservedCases) != 3 {
		t.Fatalf("expected 3 isolation test cases, got %+v", outcome.Implementation.ObservedCases)
	}
}

func TestRunSandboxedRejectsBlockedEnvAndFlagInjection(t *testing.T) {
	ctx := context.Background()
	launcher, _, err := NewTier2Launcher(ctx)
	if err != nil {
		t.Fatalf("NewTier2Launcher: %v", err)
	}
	repo, commitOID := makeTestModuleRepo(t, map[string]string{
		"go.mod": "module example.com/rej\n\ngo 1.24\n",
	})

	if _, _, err := launcher.RunSandboxed(ctx, RunConfig{
		RunID:     "run-flag-inj",
		RepoDir:   repo,
		CommitOID: commitOID,
		Packages:  []string{"-exec=/bin/sh"},
	}); err == nil {
		t.Fatalf("expected flag injection rejection")
	}

	if _, _, err := launcher.RunSandboxed(ctx, RunConfig{
		RunID:     "run-env-inj",
		RepoDir:   repo,
		CommitOID: commitOID,
		Packages:  []string{"./..."},
		AllowedEnv: map[string]string{
			"LD_PRELOAD": "/tmp/evil.so",
		},
	}); err == nil {
		t.Fatalf("expected LD_PRELOAD rejection inside sandbox")
	}
}
