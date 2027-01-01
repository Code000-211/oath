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
		PolicyDigest: sha256Hex([]byte("test-policy")),
		SpecIdentity: sha256Hex([]byte("test-spec")),
		Salt:         salt,
		TrustEpoch:   1,
		KeyID:        keyID,
		SigningKey:   priv,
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
		PolicyDigest: sha256Hex([]byte("iso-policy")),
		SpecIdentity: sha256Hex([]byte("iso-spec")),
		Salt:         "salt-iso-v1",
		TrustEpoch:   1,
		KeyID:        "test-key",
		SigningKey:   priv,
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

func TestSandboxP0P1Regressions(t *testing.T) {
	ctx := context.Background()
	launcher, _, err := NewTier2Launcher(ctx)
	if err != nil {
		t.Fatalf("NewTier2Launcher: %v", err)
	}
	repo, commitOID := makeTestModuleRepo(t, map[string]string{
		"go.mod":      "module example.com/reg\n\ngo 1.24\n",
		"ok_test.go":  "package reg\nimport (\"os\"; \"strings\"; \"testing\")\nfunc TestOK(t *testing.T) { data, err := os.ReadFile(\"/proc/self/status\"); if err != nil { t.Fatal(err) }; if !strings.Contains(string(data), \"CapEff:\\t0000000000000000\") { t.Fatalf(\"capabilities not dropped: %s\", string(data)) } }\n",
	})
	extraInputDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(extraInputDir, "data.txt"), []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, priv, _, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	// P1-01: DefaultResourceLimits enforces non-zero memory and process limits.
	defs := DefaultResourceLimits()
	if defs.MemoryBytes <= 0 || defs.MaxProcs <= 0 || defs.CPUSeconds <= 0 || defs.MaxFileSizeBytes <= 0 || defs.MaxOpenFiles <= 0 {
		t.Fatalf("DefaultResourceLimits must set concrete non-zero limits for all controls, got %+v", defs)
	}
	// P1-01: ProbeTier2WithLimits verifies caller-supplied limits actually hold.
	customLimits := DefaultResourceLimits()
	customLimits.MaxOpenFiles = 512
	customProps, _, err := ProbeTier2WithLimits(ctx, customLimits)
	if err != nil || !customProps.ResourceLimitsEnforced {
		t.Fatalf("ProbeTier2WithLimits failed for MaxOpenFiles=512: props=%+v err=%v", customProps, err)
	}

	// P1-02: --cap-drop ALL zeroes CapEff inside real bwrap sandbox.
	capOutcome, _, err := launcher.AttestRun(ctx, AttestConfig{
		Run: RunConfig{
			ProjectID:      "github.com/example/reg",
			RunID:          "run-capdrop",
			RepoDir:        repo,
			CommitOID:      commitOID,
			Packages:       []string{"./..."},
			ReadOnlyMounts: map[string]string{extraInputDir: "/ro-inputs/data"},
			Platform:       runtime.GOOS + "/" + runtime.GOARCH,
			Profile:        "go-core",
			Purpose:        "capdrop-check",
			Group:          "grp-main",
			Timeout:        60 * time.Second,
		},
		PolicyDigest: sha256Hex([]byte("pol")),
		SpecIdentity: sha256Hex([]byte("spec")),
		Salt:         "salt-reg-1",
		TrustEpoch:   1,
		KeyID:        "k1",
		SigningKey:   priv,
	})
	if err != nil || capOutcome.DomainVerdict != oath.VerdictPass {
		t.Fatalf("cap-drop/ro-inputs test failed: outcome=%+v err=%v", capOutcome, err)
	}
	// P1-03: ExpectedScope MUST remain empty when caller leaves ExpectedScope empty.
	if len(capOutcome.Implementation.ExpectedScope) != 0 {
		t.Fatalf("ExpectedScope must NOT be backfilled from observed cases, got %+v", capOutcome.Implementation.ExpectedScope)
	}

	// P0-01: ReadOnlyMounts traversal, system overmounts, and non-canonical dests MUST be rejected.
	for _, badDest := range []string{
		"/tmp/../work",
		"/work",
		"/work/sub",
		"/usr/local/go/bin/go",
		"/bin/sh",
		"/etc/ld.so.cache",
		"/ro-inputs",
		"/ro-inputs/",
		"/ro-inputs/a/../b",
		"/ro-inputs/a/",
		"relative/path",
		"/tmp/foo",
	} {
		if _, _, err := launcher.RunSandboxed(ctx, RunConfig{
			RunID:          "bad-mount",
			RepoDir:        repo,
			CommitOID:      commitOID,
			Packages:       []string{"./..."},
			ReadOnlyMounts: map[string]string{extraInputDir: badDest},
		}); err == nil {
			t.Fatalf("P0-01: expected rejection for ReadOnlyMounts dest %q", badDest)
		}
	}

	// P0-01: ReadOnlyMounts contents affect InvocationDigest & ObservableInputsDigest.
	if err := os.WriteFile(filepath.Join(extraInputDir, "data.txt"), []byte("v2-mutated"), 0o644); err != nil {
		t.Fatal(err)
	}
	mutOutcome, _, err := launcher.AttestRun(ctx, AttestConfig{
		Run: RunConfig{
			ProjectID:      "github.com/example/reg",
			RunID:          "run-capdrop-v2",
			RepoDir:        repo,
			CommitOID:      commitOID,
			Packages:       []string{"./..."},
			ReadOnlyMounts: map[string]string{extraInputDir: "/ro-inputs/data"},
			Platform:       runtime.GOOS + "/" + runtime.GOARCH,
			Profile:        "go-core",
			Purpose:        "capdrop-check",
			Group:          "grp-main",
			Timeout:        60 * time.Second,
		},
		PolicyDigest: sha256Hex([]byte("pol")),
		SpecIdentity: sha256Hex([]byte("spec")),
		Salt:         "salt-reg-1",
		TrustEpoch:   1,
		KeyID:        "k1",
		SigningKey:   priv,
	})
	if err != nil {
		t.Fatalf("mutated ro-inputs AttestRun: %v", err)
	}
	if mutOutcome.InvocationDigest == capOutcome.InvocationDigest {
		t.Fatalf("P0-01: InvocationDigest did not change when ReadOnlyMounts content changed")
	}
	if mutOutcome.ObservableInputsDigest == capOutcome.ObservableInputsDigest {
		t.Fatalf("P0-01: ObservableInputsDigest did not change when ReadOnlyMounts content changed")
	}

	// P0-02: Dangerous / unallowlisted go test flags MUST fail closed with StatusPolicyViolation.
	for _, badArgs := range [][]string{
		{"-exec=/bin/sh"},
		{"-exec", "/bin/sh"},
		{"-toolexec=/tmp/evil"},
		{"-overlay=/tmp/ov.json"},
		{"-modfile=/tmp/evil.mod"},
		{"-run=^TestTrivial$"},
		{"-skip=.*"},
		{"-short"},
		{"-gcflags=-l"},
		{"-ldflags=-X=a=b"},
		{"-asmflags=-D=X"},
		{"-args"},
		{"--"},
		{"-count=0"},
		{"-count", "2"},
		{"-tags=bad tag"},
		{"-parallel=0"},
		{"-cpu=1,0"},
		{"-unknown-flag"},
	} {
		if _, err := buildProtectedGoTestArgs(badArgs, []string{"./..."}); err == nil {
			t.Fatalf("P0-02: expected rejection for GoTestArgs %v", badArgs)
		}
	}
	// Allowed flags succeed.
	gotArgs, err := buildProtectedGoTestArgs([]string{"-v", "-race", "-tags=integration,ci", "-parallel=2", "-cpu=1,2", "-count=1", "-json"}, []string{"./..."})
	if err != nil {
		t.Fatalf("P0-02: valid allowlisted flags rejected: %v", err)
	}
	if len(gotArgs) == 0 || gotArgs[0] != "test" {
		t.Fatalf("unexpected go test args: %v", gotArgs)
	}

	// P0-03: Mutable CommitOID (HEAD, refs/..., uppercase, zero OID) rejected in both RunSandboxed and AttestRun.
	for _, badOID := range []string{
		"",
		"HEAD",
		"refs/heads/main",
		strings.ToUpper(commitOID),
		strings.Repeat("0", 40),
		"abc123",
	} {
		if _, _, err := launcher.RunSandboxed(ctx, RunConfig{
			RunID:     "bad-oid",
			RepoDir:   repo,
			CommitOID: badOID,
			Packages:  []string{"./..."},
		}); err == nil {
			t.Fatalf("P0-03: RunSandboxed accepted bad CommitOID %q", badOID)
		}
		if _, _, err := launcher.AttestRun(ctx, AttestConfig{
			Run: RunConfig{
				ProjectID: "github.com/example/reg",
				RunID:     "bad-oid",
				RepoDir:   repo,
				CommitOID: badOID,
				Packages:  []string{"./..."},
			},
			PolicyDigest: sha256Hex([]byte("pol")),
			SpecIdentity: sha256Hex([]byte("spec")),
			Salt:         "salt",
			KeyID:        "k1",
			SigningKey:   priv,
		}); err == nil {
			t.Fatalf("P0-03: AttestRun accepted bad CommitOID %q", badOID)
		}
	}

	// P1-03: Untrusted GoBin rejected.
	badLauncher := *launcher
	badLauncher.GoBin = "/bin/sh"
	if _, _, err := badLauncher.RunSandboxed(ctx, RunConfig{
		RunID:     "bad-gobin",
		RepoDir:   repo,
		CommitOID: commitOID,
		Packages:  []string{"./..."},
	}); err == nil {
		t.Fatalf("P1-03: expected rejection of untrusted GoBin")
	}

	// P1-03: Empty PolicyDigest or SpecIdentity rejected in AttestRun.
	for _, tc := range []struct {
		name, pol, spec string
	}{
		{"empty-policy", "", sha256Hex([]byte("spec"))},
		{"empty-spec", sha256Hex([]byte("pol")), ""},
	} {
		if _, _, err := launcher.AttestRun(ctx, AttestConfig{
			Run: RunConfig{
				ProjectID: "github.com/example/reg",
				RunID:     tc.name,
				RepoDir:   repo,
				CommitOID: commitOID,
				Packages:  []string{"./..."},
			},
			PolicyDigest: tc.pol,
			SpecIdentity: tc.spec,
			Salt:         "salt",
			KeyID:        "k1",
			SigningKey:   priv,
		}); err == nil {
			t.Fatalf("P1-03: expected rejection for %s", tc.name)
		}
	}
}
