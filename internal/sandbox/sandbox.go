// Package sandbox implements a genuine Tier-2 isolated execution launcher
// backed by bubblewrap (bwrap) and an out-of-sandbox DSSE outcome attestor.
//
// Security properties enforced (docs/SPEC.md §2, §5, R27, R36, R45, R46, R62):
//   - Only pinned system bwrap paths (/usr/bin/bwrap, /bin/bwrap) are accepted;
//     ambient untrusted PATH is never consulted for the sandbox binary.
//   - Constructs a minimal explicit mount namespace (NO --ro-bind / /): host
//     directories containing signing keys, tokens, or secrets are absent inside
//     the sandbox filesystem.
//   - Source checkouts are materialized fresh via gitplumb.MaterializeIsolatedCheckout
//     and mounted strictly read-only (--ro-bind <srcDir> /work).
//   - Private writable ephemeral /home, /tmp, and /cache directories are created
//     per invocation and destroyed on return.
//   - Network, IPC, PID, and UTS namespaces are unshared (--unshare-net etc.).
//   - Environment is cleared via --clearenv and populated strictly through
//     runner.BuildMinimalEnv plus sandbox-managed HOME/TMPDIR/GOCACHE/GOTOOLCHAIN.
//   - Resource limits (RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NOFILE, optional RLIMIT_AS
//     and RLIMIT_NPROC) are enforced inside the isolated child before exec.
//   - Signing keys NEVER enter the sandbox config, environment, or mount tree;
//     DSSE signing occurs strictly outside the sandbox after validation.
package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Code000-211/oath/internal/adapter/gotest"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	defaultMaxOutputBytes   = 64 * 1024 * 1024 // 64 MiB
	defaultMaxStderrBytes   = 4 * 1024 * 1024  // 4 MiB
	defaultCPUSeconds       = 300
	defaultMaxFileSizeBytes = 256 * 1024 * 1024 // 256 MiB
	defaultMaxOpenFiles     = 1024
	defaultTimeout          = 5 * time.Minute
	defaultSandboxPATH      = "/usr/local/go/bin:/usr/bin:/bin"
)

var pinnedBwrapPaths = []string{
	"/usr/bin/bwrap",
	"/bin/bwrap",
}

var pinnedGoPaths = []string{
	"/usr/local/go/bin/go",
	"/usr/bin/go",
}

// ResourceLimits specifies kernel rlimits applied inside the sandbox before exec.
type ResourceLimits struct {
	CPUSeconds       int   // RLIMIT_CPU (seconds); default 300 if <= 0
	MaxFileSizeBytes int64 // RLIMIT_FSIZE (bytes); default 256 MiB if <= 0
	MaxOpenFiles     int   // RLIMIT_NOFILE; default 1024 if <= 0
	MemoryBytes      int64 // optional RLIMIT_AS (bytes); omitted when <= 0
	MaxProcs         int   // optional RLIMIT_NPROC; omitted when <= 0
}

func (l ResourceLimits) normalized() ResourceLimits {
	out := l
	if out.CPUSeconds <= 0 {
		out.CPUSeconds = defaultCPUSeconds
	}
	if out.MaxFileSizeBytes <= 0 {
		out.MaxFileSizeBytes = defaultMaxFileSizeBytes
	}
	if out.MaxOpenFiles <= 0 {
		out.MaxOpenFiles = defaultMaxOpenFiles
	}
	return out
}

func (l ResourceLimits) shellPrefix() string {
	n := l.normalized()
	parts := []string{
		fmt.Sprintf("ulimit -t %d", n.CPUSeconds),
		fmt.Sprintf("ulimit -f %d", (n.MaxFileSizeBytes+511)/512),
		fmt.Sprintf("ulimit -n %d", n.MaxOpenFiles),
	}
	if n.MemoryBytes > 0 {
		parts = append(parts, fmt.Sprintf("ulimit -v %d", (n.MemoryBytes+1023)/1024))
	}
	if n.MaxProcs > 0 {
		parts = append(parts, fmt.Sprintf("ulimit -u %d", n.MaxProcs))
	}
	return strings.Join(parts, " && ") + ` && exec "$@"`
}

// RunConfig configures one isolated Tier-2 Go test execution.
// Notice: RunConfig intentionally contains NO signing key or credential fields.
type RunConfig struct {
	ProjectID            string
	RunID                string
	ShardID              string
	RepoDir              string // preferred: materialized fresh via gitplumb.MaterializeIsolatedCheckout
	CommitOID            string // required when RepoDir is set
	SourceDir            string // fallback pre-materialized directory when RepoDir == ""
	Packages             []string
	GoTestArgs           []string
	AllowedEnv           map[string]string
	ReadOnlyMounts       map[string]string // optional hostDir -> sandboxDest (mounted strictly --ro-bind)
	Platform             string
	Profile              string
	Purpose              string
	Group                string
	TrustDomain          string
	Timeout              time.Duration
	MaxOutputBytes       int
	ExpectedScope        []string
	PreDeclaredPlatforms map[string]oath.PlatformRule
	ClaimMappings        map[string][]string
}

// AttestConfig configures an end-to-end sandboxed verification run plus
// out-of-sandbox DSSE attestation of the resulting VerifierOutcome.
type AttestConfig struct {
	Run                      RunConfig
	AllowSubmodules          bool
	AllowLFS                 bool
	ObligationRevision       string
	DependencyManifestDigest string
	PolicyDigest             string
	SpecIdentity             string
	TrustEpoch               oath.Counter
	Salt                     string
	VerifierID               string
	CheckerID                string
	OracleIndependence       string
	EffectiveConfigDigest    string
	Bounds                   oath.Counter
	ReplayStatus             string
	KeyID                    string
	SigningKey               ed25519.PrivateKey // NEVER enters sandbox env or mounts!
}

// Tier2Launcher executes Go tests inside an ephemeral bubblewrap sandbox
// supervised from outside the sandbox.
type Tier2Launcher struct {
	BwrapPath string
	GoBin     string
	GoRoot    string
	Adapter   oath.GoTestAdapter
	Limits    ResourceLimits
}

// NewTier2Launcher probes pinned system bwrap and Go binaries and constructs
// a Tier2Launcher configured with verified isolation support.
func NewTier2Launcher(ctx context.Context) (*Tier2Launcher, oath.IsolationProperties, error) {
	props, bwrapPath, err := ProbeTier2(ctx)
	if err != nil {
		return nil, props, err
	}
	goBin, goRoot, err := resolvePinnedGo()
	if err != nil {
		return nil, props, err
	}
	return &Tier2Launcher{
		BwrapPath: bwrapPath,
		GoBin:     goBin,
		GoRoot:    goRoot,
		Adapter:   gotest.NewAdapter(),
		Limits:    ResourceLimits{}.normalized(),
	}, props, nil
}

// findPinnedBwrap checks only pinned absolute paths (/usr/bin/bwrap, /bin/bwrap).
// It never searches ambient PATH.
func findPinnedBwrap() (string, error) {
	for _, candidate := range pinnedBwrapPaths {
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		if resolved != "/usr/bin/bwrap" && resolved != "/bin/bwrap" {
			return "", oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonUnverifiedIsolation,
				fmt.Sprintf("pinned bwrap path %q resolved to unexpected target %q", candidate, resolved),
				false,
				nil,
			)
		}
		return resolved, nil
	}
	return "", oath.NewGateError(
		oath.StatusInconclusive,
		oath.ReasonUnverifiedIsolation,
		"bubblewrap (bwrap) not found at pinned paths /usr/bin/bwrap or /bin/bwrap",
		false,
		nil,
	)
}

func resolvePinnedGo() (goBin, goRoot string, err error) {
	for _, candidate := range pinnedGoPaths {
		info, statErr := os.Stat(candidate)
		if statErr != nil || info.IsDir() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		resolved, evalErr := filepath.EvalSymlinks(candidate)
		if evalErr != nil {
			continue
		}
		goBin = resolved
		goRoot = filepath.Dir(filepath.Dir(resolved))
		return goBin, goRoot, nil
	}
	return "", "", oath.NewGateError(
		oath.StatusInconclusive,
		oath.ReasonInfraFault,
		"go binary not found at pinned paths /usr/local/go/bin/go or /usr/bin/go",
		false,
		nil,
	)
}

// baseMinimalRootArgs builds bwrap mount arguments for a minimal explicit rootfs.
// Host /tmp, /root, /home, /var, and arbitrary secrets are NEVER bound inside.
func baseMinimalRootArgs(goRoot string) []string {
	args := []string{
		"--unshare-net",
		"--unshare-ipc",
		"--unshare-pid",
		"--unshare-uts",
		"--die-with-parent",
		"--new-session",
		"--clearenv",
		"--ro-bind", "/usr", "/usr",
	}

	for _, sysPath := range []string{"/lib", "/lib64", "/bin"} {
		info, err := os.Lstat(sysPath)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(sysPath)
			if err == nil && target != "" {
				args = append(args, "--symlink", target, sysPath)
			}
		} else if info.IsDir() {
			args = append(args, "--ro-bind", sysPath, sysPath)
		}
	}

	if goRoot != "" && !strings.HasPrefix(filepath.Clean(goRoot)+string(os.PathSeparator), "/usr/") {
		if info, err := os.Stat(goRoot); err == nil && info.IsDir() {
			args = append(args, "--ro-bind", goRoot, goRoot)
		}
	}

	// Minimal /etc entries needed by glibc dynamic linker only (no passwd/shadow/ssh/secrets).
	if info, err := os.Stat("/etc/ld.so.cache"); err == nil && !info.IsDir() {
		args = append(args, "--ro-bind", "/etc/ld.so.cache", "/etc/ld.so.cache")
	}

	args = append(args,
		"--proc", "/proc",
		"--dev", "/dev",
	)
	return args
}

// ProbeTier2 probes real kernel namespace isolation, read-only bind enforcement,
// private writable mounts, network denial, and rlimit enforcement using pinned bwrap.
// Every boolean field in the returned IsolationProperties reflects an actually
// verified property — never hardcoded assumptions.
func ProbeTier2(ctx context.Context) (oath.IsolationProperties, string, error) {
	var props oath.IsolationProperties
	if ctx == nil {
		ctx = context.Background()
	}

	bwrapPath, err := findPinnedBwrap()
	if err != nil {
		return props, "", err
	}

	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// Step 1: basic ephemeral namespace sandbox + minimal rootfs.
	basicArgs := append(baseMinimalRootArgs(""),
		"--tmpfs", "/tmp",
		"--dir", "/home",
		"--dir", "/cache",
		"--setenv", "PATH", defaultSandboxPATH,
		"--setenv", "HOME", "/home",
		"--setenv", "TMPDIR", "/tmp",
		"/bin/sh", "-c", "exit 0",
	)
	cmd := exec.CommandContext(probeCtx, bwrapPath, basicArgs...)
	cmd.Env = []string{}
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return props, bwrapPath, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonUnverifiedIsolation,
			fmt.Sprintf("bwrap basic namespace probe failed: %v (%s)", runErr, strings.TrimSpace(string(out))),
			false,
			runErr,
		)
	}
	props.EphemeralSandbox = true
	props.ExternalSupervisor = true

	// Prepare temporary probe directories to verify ro-bind and private writable dirs.
	probeRoot, err := os.MkdirTemp("", "oath-bwrap-probe-*")
	if err != nil {
		return props, bwrapPath, err
	}
	defer os.RemoveAll(probeRoot)

	roSrc := filepath.Join(probeRoot, "ro")
	privTmp := filepath.Join(probeRoot, "tmp")
	privHome := filepath.Join(probeRoot, "home")
	privCache := filepath.Join(probeRoot, "cache")
	for _, d := range []string{roSrc, privTmp, privHome, privCache} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return props, bwrapPath, err
		}
	}
	sentinel := filepath.Join(roSrc, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("ok"), 0o600); err != nil {
		return props, bwrapPath, err
	}

	// Step 2: verify --ro-bind denies writes, private dirs accept writes, clean HOME/TMPDIR.
	roScript := `test -f /work/sentinel.txt || exit 11
if touch /work/should-fail 2>/dev/null; then exit 12; fi
if echo x > /work/sentinel.txt 2>/dev/null; then exit 13; fi
echo ok > /tmp/w && echo ok > /home/w && echo ok > /cache/w || exit 14
test "$HOME" = "/home" && test "$TMPDIR" = "/tmp" && test "$GOCACHE" = "/cache" || exit 15
exit 0`
	roArgs := append(baseMinimalRootArgs(""),
		"--ro-bind", roSrc, "/work",
		"--bind", privTmp, "/tmp",
		"--bind", privHome, "/home",
		"--bind", privCache, "/cache",
		"--chdir", "/work",
		"--setenv", "PATH", defaultSandboxPATH,
		"--setenv", "HOME", "/home",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "GOCACHE", "/cache",
		"/bin/sh", "-c", roScript,
	)
	roCmd := exec.CommandContext(probeCtx, bwrapPath, roArgs...)
	roCmd.Env = []string{}
	if roOut, roErr := roCmd.CombinedOutput(); roErr == nil {
		if _, statErr := os.Stat(filepath.Join(roSrc, "should-fail")); errors.Is(statErr, os.ErrNotExist) {
			props.ReadOnlyInputs = true
			props.PrivateWritableOutputs = true
			props.CleanHomeTmp = true
		}
	} else {
		_ = roOut
	}

	// Step 3: verify network isolation (--unshare-net) in pure Go with zero external
	// text-processing tools required inside the sandbox:
	//   (a) sandbox /proc/self/ns/net inode differs from host /proc/self/ns/net
	//   (b) /proc/net/route has zero route entries (header only)
	//   (c) /proc/net/dev lists only loopback ("lo")
	hostNetNS, hostNSErr := os.Readlink("/proc/self/ns/net")
	netScript := `if [ ! -r /proc/net/route ] || [ ! -r /proc/net/dev ]; then exit 21; fi
echo "NS=$(readlink /proc/self/ns/net)"
echo "---ROUTE---"
cat /proc/net/route
echo "---DEV---"
cat /proc/net/dev`
	netArgs := append(baseMinimalRootArgs(""),
		"--tmpfs", "/tmp",
		"--setenv", "PATH", defaultSandboxPATH,
		"/bin/sh", "-c", netScript,
	)
	netCmd := exec.CommandContext(probeCtx, bwrapPath, netArgs...)
	netCmd.Env = []string{}
	if netOut, netErr := netCmd.Output(); netErr == nil {
		if verifyNetIsolated(string(netOut), hostNetNS, hostNSErr == nil) {
			props.NetworkDenied = true
		}
	}

	// Step 4: verify resource limits (ulimit) enforce inside the sandbox.
	limScript := (ResourceLimits{}).shellPrefix()
	limArgs := append(baseMinimalRootArgs(""),
		"--tmpfs", "/tmp",
		"--setenv", "PATH", defaultSandboxPATH,
		"/bin/sh", "-c", limScript, "--", "/bin/sh", "-c",
		fmt.Sprintf("test \"$(ulimit -t)\" = \"%d\" && test \"$(ulimit -n)\" = \"%d\"", defaultCPUSeconds, defaultMaxOpenFiles),
	)
	limCmd := exec.CommandContext(probeCtx, bwrapPath, limArgs...)
	limCmd.Env = []string{}
	if limCmd.Run() == nil {
		props.ResourceLimitsEnforced = true
	}

	return props, bwrapPath, nil
}

// RunSandboxed executes `go test -json -count=1` inside an ephemeral bwrap sandbox
// over a fresh materialized Git checkout and parses stdout via the external adapter.
func (l *Tier2Launcher) RunSandboxed(ctx context.Context, cfg RunConfig) (*oath.RunResult, oath.IsolationProperties, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if l.BwrapPath == "" {
		return nil, oath.IsolationProperties{}, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonUnverifiedIsolation,
			"Tier2Launcher missing verified BwrapPath",
			false,
			nil,
		)
	}
	adapter := l.Adapter
	if adapter == nil {
		adapter = gotest.NewAdapter()
	}
	goBin := l.GoBin
	goRoot := l.GoRoot
	if goBin == "" {
		var err error
		goBin, goRoot, err = resolvePinnedGo()
		if err != nil {
			return nil, oath.IsolationProperties{}, err
		}
	}

	// Reject flag injection via positional package arguments.
	for _, pkg := range cfg.Packages {
		if strings.HasPrefix(pkg, "-") {
			return &oath.RunResult{
				RunID:          cfg.RunID,
				ExecutionError: oath.SomeExecutionError(oath.ReasonPolicyViolation),
				DomainVerdict:  oath.VerdictUnknown,
			}, oath.IsolationProperties{}, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("package argument %q must not start with '-'", pkg),
				false,
				nil,
			)
		}
	}

	// Validate caller-supplied AllowedEnv strictly through runner.BuildMinimalEnv FIRST,
	// and reject dangerous loader/compiler/runner/Git overrides even if caller supplied them.
	for k := range cfg.AllowedEnv {
		if k != "PATH" && k != "GOTOOLCHAIN" && runner.IsBlockedEnvVar(k) {
			return &oath.RunResult{
				RunID:          cfg.RunID,
				ExecutionError: oath.SomeExecutionError(oath.ReasonPolicyViolation),
				DomainVerdict:  oath.VerdictUnknown,
			}, oath.IsolationProperties{}, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("blocked environment override %q rejected inside sandbox", k),
				false,
				nil,
			)
		}
	}
	baseEnvEntries, _, err := runner.BuildMinimalEnv(cfg.AllowedEnv, nil)
	if err != nil {
		return &oath.RunResult{
			RunID:          cfg.RunID,
			ExecutionError: oath.SomeExecutionError(oath.ReasonPolicyViolation),
			DomainVerdict:  oath.VerdictUnknown,
		}, oath.IsolationProperties{}, err
	}

	// Verify isolation properties genuinely match what we are about to enforce.
	props, probedBwrap, probeErr := ProbeTier2(ctx)
	if probeErr != nil {
		return &oath.RunResult{
			RunID:            cfg.RunID,
			InfraFault:       true,
			InfraFaultReason: probeErr.Error(),
			ExecutionError:   oath.SomeExecutionError(oath.ReasonUnverifiedIsolation),
			DomainVerdict:    oath.VerdictUnknown,
		}, props, probeErr
	}
	if probedBwrap != l.BwrapPath {
		return nil, props, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonUnverifiedIsolation,
			fmt.Sprintf("configured bwrap %q differs from verified pinned path %q", l.BwrapPath, probedBwrap),
			false,
			nil,
		)
	}

	// Create ephemeral workspace root holding private /home, /tmp, /cache, and fresh checkout.
	ephemeralRoot, err := os.MkdirTemp("", "oath-tier2-*")
	if err != nil {
		return &oath.RunResult{
			RunID:            cfg.RunID,
			InfraFault:       true,
			InfraFaultReason: fmt.Sprintf("create ephemeral sandbox dir: %v", err),
			ExecutionError:   oath.SomeExecutionError(oath.ReasonInfraFault),
			DomainVerdict:    oath.VerdictUnknown,
		}, props, err
	}
	defer os.RemoveAll(ephemeralRoot)

	privHome := filepath.Join(ephemeralRoot, "home")
	privTmp := filepath.Join(ephemeralRoot, "tmp")
	privCache := filepath.Join(ephemeralRoot, "cache")
	for _, d := range []string{privHome, privTmp, privCache} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, props, fmt.Errorf("sandbox: create private dir %s: %w", d, err)
		}
	}

	srcDir := ""
	if cfg.RepoDir != "" && cfg.CommitOID != "" {
		srcDir = filepath.Join(ephemeralRoot, "src")
		gp, err := gitplumb.New(cfg.RepoDir)
		if err != nil {
			return nil, props, fmt.Errorf("sandbox: open repo: %w", err)
		}
		if err := gp.MaterializeIsolatedCheckout(ctx, cfg.CommitOID, srcDir); err != nil {
			return nil, props, fmt.Errorf("sandbox: materialize checkout: %w", err)
		}
	} else if cfg.SourceDir != "" {
		resolved, err := filepath.EvalSymlinks(cfg.SourceDir)
		if err != nil {
			return nil, props, fmt.Errorf("sandbox: resolve SourceDir: %w", err)
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			return nil, props, fmt.Errorf("sandbox: SourceDir %q is not a directory", resolved)
		}
		srcDir = resolved
	} else {
		return nil, props, errors.New("sandbox: either (RepoDir, CommitOID) or SourceDir is required")
	}

	// Build sandbox-internal env: start from validated baseEnvEntries, then strictly
	// override HOME/TMPDIR/GOCACHE/GOPATH/GOTOOLCHAIN/PATH to sandbox-internal paths.
	envMap := make(map[string]string, len(baseEnvEntries)+6)
	for _, kv := range baseEnvEntries {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}
	sandboxPATH := filepath.Dir(goBin) + ":/usr/local/go/bin:/usr/bin:/bin"
	envMap["PATH"] = sandboxPATH
	envMap["HOME"] = "/home"
	envMap["TMPDIR"] = "/tmp"
	envMap["GOCACHE"] = "/cache"
	envMap["GOPATH"] = "/home/go"
	envMap["GOTOOLCHAIN"] = "local"

	envDigest := hashEnvMap(envMap)

	// Construct bwrap arguments.
	bwrapArgs := append(baseMinimalRootArgs(goRoot),
		"--ro-bind", srcDir, "/work",
		"--bind", privHome, "/home",
		"--bind", privTmp, "/tmp",
		"--bind", privCache, "/cache",
		"--chdir", "/work",
	)

	// Mount any explicitly approved read-only host inputs (e.g., staged module cache).
	for hostPath, dest := range cfg.ReadOnlyMounts {
		if !filepath.IsAbs(dest) || strings.HasPrefix(dest, "/work/") || dest == "/work" {
			return nil, props, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("invalid sandbox mount destination %q", dest),
				false,
				nil,
			)
		}
		resolved, err := filepath.EvalSymlinks(hostPath)
		if err != nil {
			return nil, props, fmt.Errorf("sandbox: resolve read-only mount %q: %w", hostPath, err)
		}
		bwrapArgs = append(bwrapArgs, "--ro-bind", resolved, dest)
	}

	for k, v := range envMap {
		bwrapArgs = append(bwrapArgs, "--setenv", k, v)
	}

	goArgs := buildProtectedGoTestArgs(cfg.GoTestArgs, cfg.Packages)
	bwrapArgs = append(bwrapArgs,
		"/bin/sh", "-c", l.Limits.shellPrefix(), "--", goBin,
	)
	bwrapArgs = append(bwrapArgs, goArgs...)

	commandDigest, err := sha256File(goBin)
	if err != nil {
		return nil, props, fmt.Errorf("sandbox: hash go binary: %w", err)
	}
	invDigest, err := receipt.SHA256Canonical(struct {
		BwrapPath string         `json:"bwrap_path"`
		GoBin     string         `json:"go_bin"`
		Args      []string       `json:"args"`
		Limits    ResourceLimits `json:"limits"`
		Platform  string         `json:"platform"`
		Profile   string         `json:"profile"`
		Purpose   string         `json:"purpose"`
		Group     string         `json:"group"`
	}{
		BwrapPath: l.BwrapPath,
		GoBin:     goBin,
		Args:      goArgs,
		Limits:    l.Limits.normalized(),
		Platform:  cfg.Platform,
		Profile:   cfg.Profile,
		Purpose:   cfg.Purpose,
		Group:     cfg.Group,
	})
	if err != nil {
		return nil, props, err
	}

	res := &oath.RunResult{
		RunID:             cfg.RunID,
		EnvironmentDigest: envDigest,
		InvocationDigest:  invDigest,
		CommandDigest:     commandDigest,
		ExecutionError:    oath.SomeExecutionError(oath.ReasonIncompleteExecution),
		DomainVerdict:     oath.VerdictUnknown,
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, l.BwrapPath, bwrapArgs...)
	cmd.Env = []string{} // bwrap itself receives empty ambient env

	maxOut := cfg.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultMaxOutputBytes
	}
	maxErr := defaultMaxStderrBytes
	if cfg.MaxOutputBytes > 0 && cfg.MaxOutputBytes < maxErr {
		maxErr = cfg.MaxOutputBytes
	}
	stdoutBuf := newBoundedBuffer(maxOut)
	stderrBuf := newBoundedBuffer(maxErr)
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	res.RawStdout = stdoutBuf.Bytes()
	res.RawStderr = stderrBuf.Bytes()
	res.StreamTruncated = stdoutBuf.Truncated()

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.StreamClosedCleanly = false
		res.ExitCode = -1
		res.ExecutionError = oath.SomeExecutionError("timeout")
		res.DomainVerdict = oath.VerdictTimeout
		return res, props, nil
	}

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
			res.InfraFault = true
			res.InfraFaultReason = runErr.Error()
			res.StreamClosedCleanly = false
			res.ExecutionError = oath.SomeExecutionError(oath.ReasonInfraFault)
			res.DomainVerdict = oath.VerdictUnknown
			return res, props, runErr
		}
	}

	if res.StreamTruncated {
		res.StreamClosedCleanly = false
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonStreamTruncated)
		res.DomainVerdict = oath.VerdictUnknown
		return res, props, nil
	}

	res.StreamClosedCleanly = true
	opts := oath.GoTestParseOptions{
		Platform:             cfg.Platform,
		Purpose:              cfg.Purpose,
		IndependentObserver:  true,
		ExpectedCases:        cfg.ExpectedScope,
		PreDeclaredPlatforms: cfg.PreDeclaredPlatforms,
		ClaimMappings:        cfg.ClaimMappings,
	}
	parseRes, parseErr := adapter.ParseStream(bytes.NewReader(res.RawStdout), opts)
	if parseRes != nil {
		res.ObservedCases = parseRes.ObservedCases
		res.CaseClaimLinks = parseRes.CaseClaimLinks
		res.UnmappedClaims = parseRes.UnmappedClaims
	}
	if parseErr != nil || parseRes == nil || !parseRes.StreamValid {
		res.StreamClosedCleanly = false
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonIncompleteExecution)
		res.DomainVerdict = oath.VerdictUnknown
		return res, props, nil
	}

	res.ExecutionError = oath.NullExecutionError()
	if len(parseRes.BuildFailedPkgs) > 0 ||
		len(parseRes.EarlyExitPkgs) > 0 ||
		parseRes.ZeroCaseSuite ||
		len(parseRes.DuplicateCases) > 0 ||
		len(parseRes.MissingCases) > 0 ||
		len(parseRes.UnmappedClaims) > 0 {
		res.DomainVerdict = oath.VerdictFail
		return res, props, nil
	}
	for _, link := range parseRes.CaseClaimLinks {
		if !link.Satisfied {
			res.DomainVerdict = oath.VerdictFail
			return res, props, nil
		}
	}
	for _, obs := range parseRes.ObservedCases {
		switch obs.Status {
		case oath.CasePass:
			continue
		case oath.CaseSkip:
			if gotest.IsCasePlatformExempt(obs.ID, cfg.Platform, cfg.PreDeclaredPlatforms) {
				continue
			}
			res.DomainVerdict = oath.VerdictFail
			return res, props, nil
		default:
			res.DomainVerdict = oath.VerdictFail
			return res, props, nil
		}
	}
	if res.ExitCode != 0 {
		res.DomainVerdict = oath.VerdictFail
		return res, props, nil
	}
	res.DomainVerdict = oath.VerdictPass
	return res, props, nil
}

// AttestRun executes the isolated Tier-2 run over a Git commit, constructs a
// complete oath.VerifierOutcome, validates it via receipt.ValidateVerifierOutcome,
// and signs the in-toto Statement v1 DSSE envelope OUTSIDE the sandbox.
func (l *Tier2Launcher) AttestRun(ctx context.Context, cfg AttestConfig) (*oath.VerifierOutcome, *oath.DSSEEnvelope, error) {
	if cfg.Run.RepoDir == "" || cfg.Run.CommitOID == "" {
		return nil, nil, errors.New("sandbox: AttestRun requires Run.RepoDir and Run.CommitOID")
	}
	if len(cfg.SigningKey) != ed25519.PrivateKeySize {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid ed25519 signing key", false, nil)
	}
	if strings.TrimSpace(cfg.Salt) == "" {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSaltMismatch, "AttestRun requires non-empty Salt", false, nil)
	}

	gp, err := gitplumb.New(cfg.Run.RepoDir)
	if err != nil {
		return nil, nil, fmt.Errorf("sandbox: open repo for manifest: %w", err)
	}
	manifest, err := gp.BuildSourceManifest(ctx, cfg.Run.CommitOID, cfg.AllowSubmodules, cfg.AllowLFS)
	if err != nil {
		return nil, nil, fmt.Errorf("sandbox: build source manifest: %w", err)
	}

	runRes, props, err := l.RunSandboxed(ctx, cfg.Run)
	if err != nil {
		return nil, nil, err
	}

	platform := cfg.Run.Platform
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	profile := cfg.Run.Profile
	if profile == "" {
		profile = "go-core"
	}
	purpose := cfg.Run.Purpose
	if purpose == "" {
		purpose = "contract"
	}
	group := cfg.Run.Group
	if group == "" {
		group = "grp-main"
	}
	shardID := cfg.Run.ShardID
	if shardID == "" {
		shardID = "shard-0"
	}
	trustDomain := cfg.Run.TrustDomain
	if trustDomain == "" {
		trustDomain = "ci-tier2"
	}
	verifierID := cfg.VerifierID
	if verifierID == "" {
		verifierID = "gotest-tier2"
	}
	checkerID := cfg.CheckerID
	if checkerID == "" {
		checkerID = "gotest"
	}
	oracleInd := cfg.OracleIndependence
	if oracleInd == "" {
		oracleInd = "protected_blackbox"
	}
	replayStatus := cfg.ReplayStatus
	if replayStatus == "" {
		replayStatus = "not_applicable"
	}
	oblRev := cfg.ObligationRevision
	if oblRev == "" {
		oblRev = "rev-1"
	}
	bounds := cfg.Bounds
	if bounds == 0 {
		bounds = 1
	}

	verifierBinDigest := runRes.CommandDigest
	if exe, exeErr := os.Executable(); exeErr == nil {
		if d, hashErr := sha256File(exe); hashErr == nil {
			verifierBinDigest = d
		}
	}
	bwrapDigest, err := sha256File(l.BwrapPath)
	if err != nil {
		return nil, nil, fmt.Errorf("sandbox: hash bwrap binary: %w", err)
	}
	checkerDigest := sha256Hex([]byte("gotest-adapter-v1|" + bwrapDigest + "|" + runRes.CommandDigest))

	depDigest := cfg.DependencyManifestDigest
	if depDigest == "" {
		depDigest = sha256Hex([]byte("deps|" + manifest.Digest))
	}
	policyDigest := cfg.PolicyDigest
	if policyDigest == "" {
		policyDigest = sha256Hex([]byte("policy-unpinned"))
	}
	specIdentity := cfg.SpecIdentity
	if specIdentity == "" {
		specIdentity = sha256Hex([]byte("spec-unpinned"))
	}
	effCfgDigest := cfg.EffectiveConfigDigest
	if effCfgDigest == "" {
		effCfgDigest = sha256Hex([]byte(runRes.EnvironmentDigest + "|" + runRes.InvocationDigest))
	}

	obsInputsDigest, err := receipt.SHA256Canonical(struct {
		ManifestDigest    string `json:"manifest_digest"`
		CommitOID         string `json:"commit_oid"`
		TreeOID           string `json:"tree_oid"`
		Salt              string `json:"salt"`
		EnvironmentDigest string `json:"environment_digest"`
		InvocationDigest  string `json:"invocation_digest"`
		Platform          string `json:"platform"`
		Profile           string `json:"profile"`
		Purpose           string `json:"purpose"`
	}{
		ManifestDigest:    manifest.Digest,
		CommitOID:         cfg.Run.CommitOID,
		TreeOID:           manifest.TreeOID,
		Salt:              cfg.Salt,
		EnvironmentDigest: runRes.EnvironmentDigest,
		InvocationDigest:  runRes.InvocationDigest,
		Platform:          platform,
		Profile:           profile,
		Purpose:           purpose,
	})
	if err != nil {
		return nil, nil, err
	}

	actualTier := oath.Tier1
	if props.VerifiedTier2() {
		actualTier = oath.Tier2
	}

	expectedScope := append([]string{}, cfg.Run.ExpectedScope...)
	if len(expectedScope) == 0 {
		for _, obs := range runRes.ObservedCases {
			expectedScope = append(expectedScope, obs.ID)
		}
	}

	outcome := &oath.VerifierOutcome{
		SchemaVersion:            oath.SchemaVersionVerifierOutcome,
		ProjectID:                cfg.Run.ProjectID,
		SubjectKind:              oath.SubjectKindImplementation,
		ManifestDigest:           manifest.Digest,
		Purpose:                  purpose,
		Group:                    group,
		ObligationRevision:       oblRev,
		DependencyManifestDigest: depDigest,
		PolicyDigest:             policyDigest,
		SpecIdentity:             specIdentity,
		TrustEpoch:               cfg.TrustEpoch,
		Salt:                     cfg.Salt,
		ObservableInputsDigest:   obsInputsDigest,
		RunID:                    cfg.Run.RunID,
		ShardID:                  shardID,
		VerifierID:               verifierID,
		VerifierBinaryDigest:     verifierBinDigest,
		CheckerID:                checkerID,
		CheckerDigest:            checkerDigest,
		InvocationDigest:         runRes.InvocationDigest,
		EnvironmentDigest:        runRes.EnvironmentDigest,
		Platform:                 platform,
		Profile:                  profile,
		ActualIsolationTier:      actualTier,
		ActualIsolationProps:     props,
		TrustDomain:              trustDomain,
		EvidenceKind:             "go_test_json",
		CoverageMode:             "enumerated",
		OracleIndependence:       oracleInd,
		IndependentObserver:      props.ExternalSupervisor,
		Complete:                 runRes.StreamClosedCleanly && !runRes.StreamTruncated && !runRes.TimedOut,
		Bounds:                   bounds,
		ReplayStatus:             replayStatus,
		DomainVerdict:            runRes.DomainVerdict,
		ExecutionError:           runRes.ExecutionError,
		Implementation: &oath.ImplOutcomePayload{
			ProducingCommit:       cfg.Run.CommitOID,
			CandidateTree:         manifest.TreeOID,
			SourceManifest:        *manifest,
			TestedObjectDigest:    manifest.TreeOID,
			EffectiveConfigDigest: effCfgDigest,
			ObservableGitInputs:   []string{cfg.Run.CommitOID, manifest.TreeOID},
			ExpectedScope:         expectedScope,
			ObservedCases:         runRes.ObservedCases,
			CaseClaimLinks:        runRes.CaseClaimLinks,
		},
	}

	rawOutcome, err := json.Marshal(outcome)
	if err != nil {
		return nil, nil, fmt.Errorf("sandbox: marshal VerifierOutcome: %w", err)
	}
	canonOutcome, err := receipt.CanonicalizeJSON(rawOutcome)
	if err != nil {
		return nil, nil, err
	}
	validated, err := receipt.ValidateVerifierOutcome(canonOutcome, cfg.Salt, obsInputsDigest)
	if err != nil {
		return nil, nil, fmt.Errorf("sandbox: self-validate outcome: %w", err)
	}

	// Sign OUTSIDE the sandbox using the caller's Ed25519 key (never exposed to child).
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{
				Name:   cfg.Run.ProjectID,
				Digest: map[string]string{"sha256": manifest.Digest},
			},
		},
		PredicateType: oath.PredicateTypeVerifierOutcome,
		Predicate:     canonOutcome,
	}
	env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, cfg.KeyID, cfg.SigningKey)
	if err != nil {
		return nil, nil, err
	}
	return validated, env, nil
}

func buildProtectedGoTestArgs(extraArgs, packages []string) []string {
	out := []string{"test", "-json", "-count=1"}
	for i := 0; i < len(extraArgs); i++ {
		arg := extraArgs[i]
		if i == 0 && arg == "test" {
			continue
		}
		if arg == "-json" || arg == "--json" {
			continue
		}
		if arg == "-count" || arg == "--count" {
			if i+1 < len(extraArgs) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-count=") || strings.HasPrefix(arg, "--count=") {
			continue
		}
		out = append(out, arg)
	}
	if len(packages) == 0 {
		out = append(out, "./...")
	} else {
		out = append(out, packages...)
	}
	return out
}

func hashEnvMap(envMap map[string]string) string {
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	// Deterministic sort.
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k + "=" + envMap[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newBoundedBuffer(limit int) *boundedBuffer {
	return &boundedBuffer{limit: limit}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if b.limit <= 0 {
		return n, nil
	}
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return n, nil
	}
	if len(p) > rem {
		b.buf.Write(p[:rem])
		b.truncated = true
		return n, nil
	}
	b.buf.Write(p)
	return n, nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

func verifyNetIsolated(output, hostNetNS string, haveHostNS bool) bool {
	var sandboxNS string
	section := ""
	routeHeaderSeen := false
	devHeadersSeen := 0
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "NS=") {
			sandboxNS = strings.TrimPrefix(line, "NS=")
			continue
		}
		if line == "---ROUTE---" {
			section = "route"
			continue
		}
		if line == "---DEV---" {
			section = "dev"
			continue
		}
		switch section {
		case "route":
			if !routeHeaderSeen {
				routeHeaderSeen = true
				continue
			}
			// Any data line in /proc/net/route means a route exists!
			return false
		case "dev":
			if devHeadersSeen < 2 {
				devHeadersSeen++
				continue
			}
			iface, _, ok := strings.Cut(line, ":")
			if !ok {
				return false
			}
			if strings.TrimSpace(iface) != "lo" {
				return false
			}
		}
	}
	if !routeHeaderSeen || devHeadersSeen < 2 {
		return false
	}
	if haveHostNS && (sandboxNS == "" || sandboxNS == hostNetNS) {
		return false
	}
	return true
}

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
