package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Code000-211/oath/internal/adapter/gotest"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	defaultMaxOutputBytes = 64 * 1024 * 1024 // 64 MiB safety cap when MaxOutputBytes <= 0
	defaultMaxStderrBytes = 4 * 1024 * 1024  // 4 MiB cap on captured stderr
)

// Supervisor executes `go test -json -count=1` as an independent observer outside
// candidate code, enforcing minimal env, cache separation, bounded output capture,
// and strict streaming parsing (R27, R62).
type Supervisor struct {
	adapter oath.GoTestAdapter
}

// NewSupervisor constructs a Supervisor backed by adapter.
func NewSupervisor(adapter oath.GoTestAdapter) *Supervisor {
	return &Supervisor{adapter: adapter}
}

// RunGoTest runs `go test` with `-json` and `-count=1` (forced for protected runs and --no-cache),
// private clean HOME/TMPDIR, minimal allowlisted environment, timeout, and bounded output capture.
func (s *Supervisor) RunGoTest(ctx context.Context, spec oath.RunSpec, packages []string) (*oath.RunResult, error) {
	if s.adapter == nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "nil GoTestAdapter", false, nil)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Reject flag injection via positional package arguments (P2-04).
	if err := validatePackages(packages); err != nil {
		res := &oath.RunResult{
			RunID:          spec.RunID,
			ExecutionError: oath.SomeExecutionError(oath.ReasonPolicyViolation),
			DomainVerdict:  oath.VerdictUnknown,
		}
		return res, err
	}

	// Validate cache separation before creating directories or executing.
	ciMode := spec.IsolationTier >= oath.Tier2
	if err := ValidateCacheConfig(spec.IsolationTier, spec.TrustDomain, spec.BuildCacheDir, ciMode, spec.NoCache); err != nil {
		res := &oath.RunResult{
			RunID:          spec.RunID,
			ExecutionError: oath.SomeExecutionError(oath.ReasonCacheIsolationViolation),
			DomainVerdict:  oath.VerdictUnknown,
		}
		return res, err
	}

	// Create ephemeral private HOME, TMPDIR, and (if cold/no-cache) GOCACHE.
	ephemeralRoot, err := os.MkdirTemp("", "oath-run-*")
	if err != nil {
		res := &oath.RunResult{
			RunID:            spec.RunID,
			InfraFault:       true,
			InfraFaultReason: fmt.Sprintf("create ephemeral dir: %v", err),
			ExecutionError:   oath.SomeExecutionError(oath.ReasonInfraFault),
			DomainVerdict:    oath.VerdictUnknown,
		}
		return res, err
	}
	defer os.RemoveAll(ephemeralRoot)

	homeDir := filepath.Join(ephemeralRoot, "home")
	tmpDir := filepath.Join(ephemeralRoot, "tmp")
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return nil, fmt.Errorf("create private HOME: %w", err)
	}
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("create private TMPDIR: %w", err)
	}

	// Validate caller-supplied AllowedEnv strictly via BuildMinimalEnv FIRST (P0-11, P1-20).
	baseEntries, _, err := BuildMinimalEnv(spec.AllowedEnv, nil)
	if err != nil {
		res := &oath.RunResult{
			RunID:          spec.RunID,
			ExecutionError: oath.SomeExecutionError(oath.ReasonPolicyViolation),
			DomainVerdict:  oath.VerdictUnknown,
		}
		return res, err
	}

	// Inject Supervisor-managed private HOME, TMPDIR, and GOCACHE AFTER allowlist validation.
	goCacheDir := filepath.Join(ephemeralRoot, "gocache")
	if spec.BuildCacheDir != "" && !spec.NoCache {
		goCacheDir = filepath.Clean(spec.BuildCacheDir)
	} else {
		if err := os.MkdirAll(goCacheDir, 0o700); err != nil {
			return nil, fmt.Errorf("create cold GOCACHE: %w", err)
		}
	}
	envEntries, envDigest := injectInternalEnv(baseEntries, map[string]string{
		"HOME":    homeDir,
		"TMPDIR":  tmpDir,
		"GOCACHE": goCacheDir,
	})

	// Resolve executable strictly against the minimal env PATH (defaultImmutablePATH or
	// explicitly allowlisted spec.AllowedEnv["PATH"]), NEVER ambient os.Environ() (P1-20).
	cmdName := spec.Command
	if cmdName == "" {
		cmdName = "go"
	}
	resolvedCmd, err := resolveExecutable(cmdName, envEntries)
	if err != nil {
		res := &oath.RunResult{
			RunID:             spec.RunID,
			InfraFault:        true,
			InfraFaultReason:  fmt.Sprintf("resolve command %q: %v", cmdName, err),
			EnvironmentDigest: envDigest,
			ExecutionError:    oath.SomeExecutionError(oath.ReasonInfraFault),
			DomainVerdict:     oath.VerdictUnknown,
		}
		return res, err
	}
	commandDigest, err := sha256File(resolvedCmd)
	if err != nil {
		res := &oath.RunResult{
			RunID:             spec.RunID,
			InfraFault:        true,
			InfraFaultReason:  fmt.Sprintf("hash command binary %q: %v", resolvedCmd, err),
			EnvironmentDigest: envDigest,
			ExecutionError:    oath.SomeExecutionError(oath.ReasonInfraFault),
			DomainVerdict:     oath.VerdictUnknown,
		}
		return res, err
	}

	// Build protected go test args: always inject -json and -count=1 (for protected runs / --no-cache).
	forceCountOne := ShouldForceCountOne(spec.IsolationTier, spec.NoCache, true)
	args := buildGoTestArgs(spec.Args, packages, forceCountOne)
	invocationDigest, err := computeInvocationDigest(resolvedCmd, args, spec)
	if err != nil {
		res := &oath.RunResult{
			RunID:             spec.RunID,
			EnvironmentDigest: envDigest,
			CommandDigest:     commandDigest,
			ExecutionError:    oath.SomeExecutionError(oath.ReasonPolicyViolation),
			DomainVerdict:     oath.VerdictUnknown,
		}
		return res, err
	}

	res := &oath.RunResult{
		RunID:             spec.RunID,
		EnvironmentDigest: envDigest,
		InvocationDigest:  invocationDigest,
		CommandDigest:     commandDigest,
		ExecutionError:    oath.SomeExecutionError(oath.ReasonIncompleteExecution),
		DomainVerdict:     oath.VerdictUnknown,
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, resolvedCmd, args...)
	cmd.Dir = spec.WorkDir
	cmd.Env = envEntries

	maxOut := spec.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultMaxOutputBytes
	}
	maxErr := defaultMaxStderrBytes
	if spec.MaxOutputBytes > 0 && spec.MaxOutputBytes < maxErr {
		maxErr = spec.MaxOutputBytes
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
		return res, nil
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
			return res, runErr
		}
	}

	if res.StreamTruncated {
		res.StreamClosedCleanly = false
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonStreamTruncated)
		res.DomainVerdict = oath.VerdictUnknown
		return res, nil
	}

	res.StreamClosedCleanly = true
	s.parseAndPopulate(bytes.NewReader(res.RawStdout), spec, true, res)
	return res, nil
}

// ParseExternalGoTestStream parses a `go test -json` stream from an existing qualified CI run
// while strictly enforcing the independent-observer contract (R27).
// If spec.IsolationProps.ExternalSupervisor is false, the candidate-only report is rejected.
func (s *Supervisor) ParseExternalGoTestStream(r io.Reader, spec oath.RunSpec) (*oath.RunResult, error) {
	if s.adapter == nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "nil GoTestAdapter", false, nil)
	}
	res := &oath.RunResult{
		RunID:          spec.RunID,
		ExecutionError: oath.SomeExecutionError(oath.ReasonIncompleteExecution),
		DomainVerdict:  oath.VerdictUnknown,
	}

	if !spec.IsolationProps.ExternalSupervisor {
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonMissingIndependentObserver)
		res.DomainVerdict = oath.VerdictUnknown
		return res, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonMissingIndependentObserver,
			"external go test stream lacks independent external supervisor attestation",
			false,
			nil,
		)
	}
	if r == nil {
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonIncompleteExecution)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "nil stream reader", false, nil)
	}

	maxOut := spec.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = defaultMaxOutputBytes
	}
	buf := newBoundedBuffer(maxOut)
	if _, err := io.Copy(buf, r); err != nil {
		res.RawStdout = buf.Bytes()
		res.StreamTruncated = buf.Truncated()
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonIncompleteExecution)
		return res, err
	}
	res.RawStdout = buf.Bytes()
	res.StreamTruncated = buf.Truncated()
	if res.StreamTruncated {
		res.StreamClosedCleanly = false
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonStreamTruncated)
		res.DomainVerdict = oath.VerdictUnknown
		return res, nil
	}

	_, envDigest, err := BuildMinimalEnv(spec.AllowedEnv, nil)
	if err != nil {
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonPolicyViolation)
		res.DomainVerdict = oath.VerdictUnknown
		return res, err
	}
	res.EnvironmentDigest = envDigest
	invDigest, err := computeInvocationDigest(spec.Command, spec.Args, spec)
	if err != nil {
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonPolicyViolation)
		res.DomainVerdict = oath.VerdictUnknown
		return res, err
	}
	res.InvocationDigest = invDigest
	res.StreamClosedCleanly = true
	s.parseAndPopulate(bytes.NewReader(res.RawStdout), spec, true, res)
	return res, nil
}

func (s *Supervisor) parseAndPopulate(r io.Reader, spec oath.RunSpec, independent bool, res *oath.RunResult) {
	opts := oath.GoTestParseOptions{
		Platform:             spec.Platform,
		Purpose:              spec.Purpose,
		IndependentObserver:  independent,
		ExpectedPackages:     spec.ExpectedPackages,
		ExpectedCases:        spec.ExpectedScope,
		PreDeclaredPlatforms: spec.PreDeclaredPlatforms,
		ClaimMappings:        spec.ClaimMappings,
	}
	parseRes, parseErr := s.adapter.ParseStream(r, opts)
	if parseRes != nil {
		res.ObservedCases = parseRes.ObservedCases
		res.CaseClaimLinks = parseRes.CaseClaimLinks
		res.UnmappedClaims = parseRes.UnmappedClaims
	}

	if parseErr != nil || parseRes == nil || !parseRes.StreamValid {
		res.StreamClosedCleanly = false
		res.ExecutionError = oath.SomeExecutionError(oath.ReasonIncompleteExecution)
		res.DomainVerdict = oath.VerdictUnknown
		return
	}

	// Clean parse succeeded: explicit null execution_error on both clean pass and domain fail!
	res.ExecutionError = oath.NullExecutionError()

	if len(parseRes.BuildFailedPkgs) > 0 ||
		len(parseRes.EarlyExitPkgs) > 0 ||
		parseRes.ZeroCaseSuite ||
		len(parseRes.DuplicateCases) > 0 ||
		len(parseRes.MissingCases) > 0 ||
		len(parseRes.UnmappedClaims) > 0 {
		res.DomainVerdict = oath.VerdictFail
		return
	}

	// Any unsatisfied case-claim link must fail the run (P1-06, R32).
	for _, link := range parseRes.CaseClaimLinks {
		if !link.Satisfied {
			res.DomainVerdict = oath.VerdictFail
			return
		}
	}

	for _, obs := range parseRes.ObservedCases {
		switch obs.Status {
		case oath.CasePass:
			continue
		case oath.CaseSkip:
			// Only an explicit pre-declared platform rule exempts a skip from failing.
			if gotest.IsCasePlatformExempt(obs.ID, spec.Platform, spec.PreDeclaredPlatforms) {
				continue
			}
			res.DomainVerdict = oath.VerdictFail
			return
		default:
			res.DomainVerdict = oath.VerdictFail
			return
		}
	}

	if res.ExitCode != 0 {
		res.DomainVerdict = oath.VerdictFail
		return
	}
	res.DomainVerdict = oath.VerdictPass
}

func validatePackages(packages []string) error {
	for _, pkg := range packages {
		if strings.HasPrefix(pkg, "-") {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("package argument %q must not start with '-'", pkg),
				false,
				nil,
			)
		}
	}
	return nil
}

func injectInternalEnv(baseEntries []string, internal map[string]string) ([]string, string) {
	upperInternal := make(map[string]bool, len(internal))
	for k := range internal {
		upperInternal[strings.ToUpper(k)] = true
	}
	envMap := make(map[string]string, len(baseEntries)+len(internal))
	for _, kv := range baseEntries {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if upperInternal[strings.ToUpper(k)] {
			continue
		}
		envMap[k] = v
	}
	for k, v := range internal {
		envMap[k] = v
	}
	return finalizeEnvEntries(envMap)
}

func buildGoTestArgs(baseArgs, packages []string, forceCountOne bool) []string {
	out := make([]string, 0, len(baseArgs)+len(packages)+4)
	hasTestSubcmd := false
	hasJSON := false
	hasCountOne := false

	for i := 0; i < len(baseArgs); i++ {
		arg := baseArgs[i]
		if i == 0 && arg == "test" {
			hasTestSubcmd = true
			out = append(out, arg)
			continue
		}
		if arg == "-json" || arg == "--json" {
			hasJSON = true
			out = append(out, "-json")
			continue
		}
		if forceCountOne {
			if arg == "-count" || arg == "--count" {
				// Replace caller's -count <n> with -count=1.
				if i+1 < len(baseArgs) {
					i++
				}
				if !hasCountOne {
					out = append(out, "-count=1")
					hasCountOne = true
				}
				continue
			}
			if strings.HasPrefix(arg, "-count=") || strings.HasPrefix(arg, "--count=") {
				if !hasCountOne {
					out = append(out, "-count=1")
					hasCountOne = true
				}
				continue
			}
		}
		out = append(out, arg)
	}

	prefix := make([]string, 0, 3)
	if !hasTestSubcmd {
		prefix = append(prefix, "test")
	}
	if !hasJSON {
		prefix = append(prefix, "-json")
	}
	if forceCountOne && !hasCountOne {
		prefix = append(prefix, "-count=1")
	}

	final := make([]string, 0, len(prefix)+len(out)+len(packages))
	if hasTestSubcmd {
		final = append(final, out[0])
		final = append(final, prefix...)
		final = append(final, out[1:]...)
	} else {
		final = append(final, prefix...)
		final = append(final, out...)
	}
	for _, pkg := range packages {
		if strings.HasPrefix(pkg, "-") {
			continue
		}
		final = append(final, pkg)
	}
	return final
}

func resolveExecutable(cmdName string, envEntries []string) (string, error) {
	if strings.ContainsRune(cmdName, os.PathSeparator) {
		info, err := os.Stat(cmdName)
		if err != nil {
			return "", err
		}
		if info.IsDir() {
			return "", fmt.Errorf("%q is a directory", cmdName)
		}
		return filepath.Abs(cmdName)
	}
	var pathVal string
	for _, entry := range envEntries {
		if strings.HasPrefix(entry, "PATH=") {
			pathVal = strings.TrimPrefix(entry, "PATH=")
			break
		}
	}
	for _, dir := range strings.Split(pathVal, string(os.PathListSeparator)) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, cmdName)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("executable %q not found in minimal PATH %q", cmdName, pathVal)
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

func computeInvocationDigest(resolvedCmd string, args []string, spec oath.RunSpec) (string, error) {
	payload := struct {
		Command  string   `json:"command"`
		Args     []string `json:"args"`
		WorkDir  string   `json:"work_dir"`
		Platform string   `json:"platform"`
		Profile  string   `json:"profile"`
		Purpose  string   `json:"purpose"`
		Group    string   `json:"group"`
		NoCache  bool     `json:"no_cache"`
	}{
		Command:  resolvedCmd,
		Args:     args,
		WorkDir:  spec.WorkDir,
		Platform: spec.Platform,
		Profile:  spec.Profile,
		Purpose:  spec.Purpose,
		Group:    spec.Group,
		NoCache:  spec.NoCache,
	}
	return receipt.SHA256Canonical(payload)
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
		return n, nil // drain cleanly so child never blocks on pipe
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

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
