// Package stdio implements the versioned external stdio verifier protocol
// (oath.adapter.stdio/v1, docs/SPEC.md §4).
//
// It verifies the trusted launcher binary SHA-256 digest before spawning, runs with
// runner.BuildMinimalEnv, enforces timeouts and bounded stdout/stderr (marking truncation
// as an error, never complete), decodes JSON strictly via receipt.DecodeStrictJSON,
// requires explicit non-empty evidence_kind, and enforces that exit code 0 or aggregate
// counts (passed_count) never satisfy enumerated obligations without explicit per-case
// terminal records.
package stdio

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// SchemaVersion is the pinned external stdio verifier protocol schema.
	SchemaVersion = "oath.adapter.stdio/v1"

	// DefaultTimeout bounds subprocess execution when LauncherConfig.Timeout <= 0.
	DefaultTimeout = 30 * time.Second

	// DefaultMaxStdoutBytes bounds stdout capture when LauncherConfig.MaxStdoutBytes <= 0.
	DefaultMaxStdoutBytes = 16 * 1024 * 1024

	// DefaultMaxStderrBytes bounds stderr capture when LauncherConfig.MaxStderrBytes <= 0.
	DefaultMaxStderrBytes = 64 * 1024
)

// Request is the canonical JSON request written to the external verifier's stdin.
type Request struct {
	SchemaVersion string            `json:"schema_version"`
	RunID         string            `json:"run_id"`
	WorkDir       string            `json:"work_dir,omitempty"`
	Platform      string            `json:"platform,omitempty"`
	Purpose       string            `json:"purpose,omitempty"`
	Profile       string            `json:"profile,omitempty"`
	ExpectedCases []string          `json:"expected_cases,omitempty"`
	Params        map[string]string `json:"params,omitempty"`
}

// Response is the strict JSON response expected on the external verifier's stdout.
type Response struct {
	SchemaVersion  string               `json:"schema_version"`
	RunID          string               `json:"run_id"`
	EvidenceKind   string               `json:"evidence_kind"`
	DomainVerdict  oath.DomainVerdict   `json:"domain_verdict"`
	ExecutionError oath.NullableError   `json:"execution_error"`
	Complete       bool                 `json:"complete"`
	PassedCount    *oath.Counter        `json:"passed_count,omitempty"`
	FailedCount    *oath.Counter        `json:"failed_count,omitempty"`
	SkippedCount   *oath.Counter        `json:"skipped_count,omitempty"`
	Cases          []oath.ObservedCase  `json:"cases,omitempty"`
	CaseClaimLinks []oath.CaseClaimLink `json:"case_claim_links,omitempty"`
	Diagnostic     string               `json:"diagnostic,omitempty"`
}

// LauncherConfig configures trusted external verifier spawning and bounds.
type LauncherConfig struct {
	BinaryPath          string
	ExpectedSHA256      string
	Args                []string
	AllowedEnv          map[string]string
	EnvOverrides        map[string]string
	Timeout             time.Duration
	MaxStdoutBytes      int
	MaxStderrBytes      int
	IndependentObserver bool
}

// RunResult captures execution metadata, integrity flags, and validated per-case outcomes.
type RunResult struct {
	Response          *Response
	ExitCode          int
	TimedOut          bool
	Truncated         bool
	StreamValid       bool
	StreamError       string
	BinarySHA256      string
	EnvironmentDigest string
	ObservedCases     []oath.ObservedCase
	MissingCases      []string
	DuplicateCases    []string
	RawStdout         []byte
	RawStderr         []byte
}

// Adapter executes and validates external verifiers speaking oath.adapter.stdio/v1.
type Adapter struct{}

// NewAdapter returns a new stdio verifier Adapter.
func NewAdapter() *Adapter {
	return &Adapter{}
}

func validateBinaryInputs(binaryPath, expectedHex string) (string, error) {
	if strings.TrimSpace(binaryPath) == "" || !filepath.IsAbs(binaryPath) {
		return "", oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("launcher binary path %q must be non-empty and absolute", binaryPath),
			false,
			nil,
		)
	}
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if len(want) != 64 || !isHexString(want) {
		return "", oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"expected_sha256 must be a 64-character hex SHA-256 digest",
			false,
			nil,
		)
	}
	parent := filepath.Clean(filepath.Dir(binaryPath))
	evalParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return "", oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("resolve launcher parent directory %q failed", parent),
			false,
			err,
		)
	}
	if filepath.Clean(evalParent) != parent {
		return "", oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("launcher binary parent directory %q contains symlink (resolved to %q)", parent, evalParent),
			false,
			nil,
		)
	}
	return want, nil
}

func openVerifiedRegularExecutable(binaryPath string) (*os.File, error) {
	fd, err := syscall.Open(binaryPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("launcher binary %q must not be a symlink", binaryPath),
				false,
				err,
			)
		}
		return nil, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("open launcher binary %q failed", binaryPath),
			false,
			err,
		)
	}
	f := os.NewFile(uintptr(fd), binaryPath)
	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("stat launcher binary %q failed", binaryPath),
			false,
			err,
		)
	}
	if !finfo.Mode().IsRegular() {
		f.Close()
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("launcher binary %q must be a regular file", binaryPath),
			false,
			nil,
		)
	}
	if finfo.Mode().Perm()&0o111 == 0 {
		f.Close()
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("launcher binary %q is not executable", binaryPath),
			false,
			nil,
		)
	}
	return f, nil
}

// VerifyBinaryDigest checks that binaryPath is an absolute path with non-symlink parent
// directories pointing to a non-symlink regular executable file whose SHA-256 digest
// matches expectedHex (64 hex characters).
func VerifyBinaryDigest(binaryPath, expectedHex string) (string, error) {
	want, err := validateBinaryInputs(binaryPath, expectedHex)
	if err != nil {
		return "", err
	}
	f, err := openVerifiedRegularExecutable(binaryPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			fmt.Sprintf("hash launcher binary %q failed", binaryPath),
			false,
			err,
		)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return "", oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("launcher binary SHA-256 mismatch: got %s, expected %s", got, want),
			false,
			nil,
		)
	}
	return got, nil
}

// verifyAndStageBinary eliminates verify-vs-exec TOCTOU (P0-16) by opening the binary once
// with O_RDONLY|O_NOFOLLOW, hashing while copying into a private 0700 ephemeral directory
// as a 0500 fsynced executable, and returning that staged copy for execution.
func verifyAndStageBinary(binaryPath, expectedHex string) (stagedPath, stageDir, gotDigest string, err error) {
	want, err := validateBinaryInputs(binaryPath, expectedHex)
	if err != nil {
		return "", "", "", err
	}
	src, err := openVerifiedRegularExecutable(binaryPath)
	if err != nil {
		return "", "", "", err
	}
	defer src.Close()

	dir, err := os.MkdirTemp("", "oath-stdio-*")
	if err != nil {
		return "", "", "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "create ephemeral staging dir failed", false, err)
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	if err := os.Chmod(dir, 0o700); err != nil {
		cleanup()
		return "", "", "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "chmod ephemeral staging dir failed", false, err)
	}
	dstPath := filepath.Join(dir, filepath.Base(binaryPath))
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		cleanup()
		return "", "", "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "create staged binary failed", false, err)
	}

	h := sha256.New()
	if _, err := io.Copy(dst, io.TeeReader(src, h)); err != nil {
		dst.Close()
		cleanup()
		return "", "", "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, fmt.Sprintf("stage/hash launcher binary %q failed", binaryPath), false, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		dst.Close()
		cleanup()
		return "", "", "", oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("launcher binary SHA-256 mismatch: got %s, expected %s", got, want),
			false,
			nil,
		)
	}
	if err := dst.Sync(); err != nil {
		dst.Close()
		cleanup()
		return "", "", "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "fsync staged binary failed", false, err)
	}
	if err := dst.Chmod(0o500); err != nil {
		dst.Close()
		cleanup()
		return "", "", "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "chmod staged binary failed", false, err)
	}
	if err := dst.Close(); err != nil {
		cleanup()
		return "", "", "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, "close staged binary failed", false, err)
	}
	return dstPath, dir, got, nil
}

func validateWorkDir(workDir string) (string, error) {
	absWorkDir, err := filepath.Abs(workDir)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("invalid work_dir %q", workDir), false, err)
	}
	cleanAbs := filepath.Clean(absWorkDir)
	linfo, err := os.Lstat(cleanAbs)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("lstat work_dir %q failed", cleanAbs), false, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("work_dir %q must not be a symlink", cleanAbs), false, nil)
	}
	if !linfo.IsDir() {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("work_dir %q must be a directory", cleanAbs), false, nil)
	}
	evalWorkDir, err := filepath.EvalSymlinks(cleanAbs)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("resolve work_dir %q failed", cleanAbs), false, err)
	}
	if filepath.Clean(evalWorkDir) != cleanAbs {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, fmt.Sprintf("work_dir %q contains symlink component (resolved to %q)", cleanAbs, evalWorkDir), false, nil)
	}
	return cleanAbs, nil
}

// Execute verifies the launcher digest, constructs a minimal environment, runs the verifier
// with timeout and bounded stdout/stderr, and strictly validates its oath.adapter.stdio/v1 response.
func (a *Adapter) Execute(ctx context.Context, cfg LauncherConfig, req Request) (*RunResult, error) {
	res := &RunResult{
		StreamValid: false,
	}

	if req.SchemaVersion != SchemaVersion {
		return res, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("invalid stdio request schema_version %q; required %q", req.SchemaVersion, SchemaVersion),
			false,
			nil,
		)
	}
	if strings.TrimSpace(req.RunID) == "" {
		return res, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"stdio request missing required run_id",
			false,
			nil,
		)
	}

	// Reject blocked environment variables in AllowedEnv before BuildMinimalEnv (P0-18).
	for k := range cfg.AllowedEnv {
		if runner.IsBlockedEnvVar(k) {
			err := oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("blocked dangerous environment variable %q in AllowedEnv", k),
				false,
				nil,
			)
			res.StreamError = err.Error()
			return res, err
		}
	}

	// Reject symlinked WorkDir (P2-03).
	var safeWorkDir string
	if req.WorkDir != "" {
		var wdErr error
		safeWorkDir, wdErr = validateWorkDir(req.WorkDir)
		if wdErr != nil {
			res.StreamError = wdErr.Error()
			return res, wdErr
		}
	}

	// Verify digest and stage private verified copy to eliminate verify-vs-exec TOCTOU (P0-16).
	stagedPath, stageDir, digest, err := verifyAndStageBinary(cfg.BinaryPath, cfg.ExpectedSHA256)
	if err != nil {
		res.StreamError = err.Error()
		return res, err
	}
	defer os.RemoveAll(stageDir)
	res.BinarySHA256 = digest

	env, envDigest, err := runner.BuildMinimalEnv(cfg.AllowedEnv, cfg.EnvOverrides)
	if err != nil {
		res.StreamError = err.Error()
		return res, err
	}
	res.EnvironmentDigest = envDigest

	rawReq, err := json.Marshal(req)
	if err != nil {
		return res, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "marshal stdio request failed", false, err)
	}
	canonReq, err := receipt.CanonicalizeJSON(rawReq)
	if err != nil {
		return res, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxStdout := cfg.MaxStdoutBytes
	if maxStdout <= 0 {
		maxStdout = DefaultMaxStdoutBytes
	}
	maxStderr := cfg.MaxStderrBytes
	if maxStderr <= 0 {
		maxStderr = DefaultMaxStderrBytes
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, stagedPath, cfg.Args...)
	cmd.Env = env
	if safeWorkDir != "" {
		cmd.Dir = safeWorkDir
	}
	cmd.Stdin = bytes.NewReader(canonReq)

	stdoutBuf := &boundedWriter{limit: maxStdout}
	stderrBuf := &boundedWriter{limit: maxStderr}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	runErr := cmd.Run()
	res.RawStdout = stdoutBuf.Bytes()
	res.RawStderr = stderrBuf.Bytes()

	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}

	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.StreamError = fmt.Sprintf("stdio verifier timed out after %s", timeout)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, res.StreamError, false, runCtx.Err())
	}
	if stdoutBuf.Truncated() {
		res.Truncated = true
		res.StreamError = fmt.Sprintf("stdio verifier stdout exceeded %d bytes", maxStdout)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonStreamTruncated, res.StreamError, false, nil)
	}
	if stderrBuf.Truncated() {
		res.Truncated = true
		res.StreamError = fmt.Sprintf("stdio verifier stderr exceeded %d bytes", maxStderr)
		return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonStreamTruncated, res.StreamError, false, nil)
	}
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			res.StreamError = fmt.Sprintf("execute stdio verifier: %v", runErr)
			return res, oath.NewGateError(oath.StatusInconclusive, oath.ReasonIncompleteExecution, res.StreamError, false, runErr)
		}
		// Non-zero exit code: still parse stdout if present, but never allow DomainVerdict==pass.
	}

	resp, cases, missing, dupes, valErr := validateResponseInternal(res.RawStdout, req, cfg.IndependentObserver, res.ExitCode)
	res.Response = resp
	res.ObservedCases = cases
	res.MissingCases = missing
	res.DuplicateCases = dupes
	if valErr != nil {
		res.StreamError = valErr.Error()
		return res, valErr
	}

	if res.ExitCode != 0 && resp.DomainVerdict == oath.VerdictPass {
		err := oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonIncompleteExecution,
			fmt.Sprintf("stdio verifier exited with status %d while claiming domain_verdict=pass", res.ExitCode),
			false,
			nil,
		)
		res.StreamError = err.Error()
		return res, err
	}

	res.StreamValid = true
	return res, nil
}

// ValidateResponse strictly validates raw stdout JSON bytes against oath.adapter.stdio/v1 and req.
func ValidateResponse(raw []byte, req Request, independentObserver bool) (*Response, []oath.ObservedCase, error) {
	resp, cases, _, _, err := validateResponseInternal(raw, req, independentObserver, 0)
	return resp, cases, err
}

func validateResponseInternal(raw []byte, req Request, independentObserver bool, exitCode int) (*Response, []oath.ObservedCase, []string, []string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil, nil, nil, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			"empty stdio verifier response",
			false,
			nil,
		)
	}

	var resp Response
	if err := receipt.DecodeStrictJSON(trimmed, &resp); err != nil {
		return nil, nil, nil, nil, err
	}

	if resp.SchemaVersion != SchemaVersion {
		return &resp, nil, nil, nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("invalid stdio response schema_version %q; required %q", resp.SchemaVersion, SchemaVersion),
			false,
			nil,
		)
	}
	if resp.RunID != req.RunID {
		return &resp, nil, nil, nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("stdio response run_id %q does not match request run_id %q", resp.RunID, req.RunID),
			false,
			nil,
		)
	}
	if strings.TrimSpace(resp.EvidenceKind) == "" {
		return &resp, nil, nil, nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"stdio response missing required non-empty evidence_kind",
			false,
			nil,
		)
	}
	if !resp.ExecutionError.Present {
		return &resp, nil, nil, nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonMissingExecutionErrorField,
			"stdio response missing mandatory explicit execution_error field (absence != null)",
			false,
			nil,
		)
	}
	switch resp.DomainVerdict {
	case oath.VerdictPass, oath.VerdictFail, oath.VerdictUnknown, oath.VerdictTimeout:
	default:
		return &resp, nil, nil, nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("invalid stdio response domain_verdict %q", resp.DomainVerdict),
			false,
			nil,
		)
	}
	if !resp.Complete {
		return &resp, nil, nil, nil, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			"stdio response marked complete=false",
			false,
			nil,
		)
	}
	if resp.DomainVerdict == oath.VerdictPass && !resp.ExecutionError.IsExplicitNull() {
		return &resp, nil, nil, nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			"stdio response claims domain_verdict=pass with non-null execution_error",
			false,
			nil,
		)
	}

	// Normalize and deduplicate explicit per-case records.
	seen := make(map[string]int, len(resp.Cases))
	byID := make(map[string]oath.ObservedCase, len(resp.Cases))
	dupSet := make(map[string]bool)

	for i, c := range resp.Cases {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			return &resp, nil, nil, nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("stdio response cases[%d] missing required non-empty id", i),
				false,
				nil,
			)
		}
		if !isValidCaseOutcomeStatus(c.Status) {
			return &resp, nil, nil, nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("stdio response cases[%d] (%q) has invalid status %q", i, id, c.Status),
				false,
				nil,
			)
		}
		c.ID = id
		if c.Platform == "" {
			c.Platform = req.Platform
		}
		if c.Purpose == "" {
			c.Purpose = req.Purpose
		}
		c.Independent = independentObserver

		seen[id]++
		if seen[id] > 1 {
			dupSet[id] = true
			prev := byID[id]
			prev.Status = oath.CaseDuplicate
			prev.TerminalCount = oath.Counter(seen[id])
			byID[id] = prev
			continue
		}
		if c.Status == oath.CasePass && c.TerminalCount != 1 {
			c.Status = oath.CaseIncomplete
		}
		byID[id] = c
	}

	cases := make([]oath.ObservedCase, 0, len(byID))
	for _, c := range byID {
		cases = append(cases, c)
	}
	sort.Slice(cases, func(i, j int) bool {
		return cases[i].ID < cases[j].ID
	})
	dupes := sortedKeys(dupSet)

	// Enumerated obligations MUST be backed by explicit per-case terminal records:
	// exit code 0 or aggregate passed_count NEVER satisfies enumerated obligations!
	missingSet := make(map[string]bool)
	for _, exp := range req.ExpectedCases {
		obs, ok := byID[exp]
		if !ok || obs.Status == oath.CaseIncomplete {
			missingSet[exp] = true
		}
	}
	missing := sortedKeys(missingSet)

	if len(req.ExpectedCases) > 0 && len(resp.Cases) == 0 {
		msg := fmt.Sprintf("enumerated obligations (%d expected cases) cannot be satisfied by exit code %d or aggregate counts without explicit per-case terminal records", len(req.ExpectedCases), exitCode)
		return &resp, cases, missing, dupes, oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonRequiredCaseMissing,
			msg,
			false,
			nil,
		)
	}
	if resp.PassedCount != nil && *resp.PassedCount > 0 && len(resp.Cases) == 0 {
		return &resp, cases, missing, dupes, oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonRequiredCaseMissing,
			"aggregate passed_count cannot satisfy verifier outcome without explicit per-case terminal records",
			false,
			nil,
		)
	}
	if len(dupes) > 0 {
		return &resp, cases, missing, dupes, oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonDuplicateTerminalEvent,
			fmt.Sprintf("duplicate terminal case records: %s", strings.Join(dupes, ", ")),
			false,
			nil,
		)
	}
	if len(missing) > 0 {
		return &resp, cases, missing, dupes, oath.NewGateError(
			oath.StatusFailed,
			oath.ReasonRequiredCaseMissing,
			fmt.Sprintf("missing explicit terminal case records: %s", strings.Join(missing, ", ")),
			false,
			nil,
		)
	}

	// Zero-case suite and non-passing cases can never yield domain_verdict=pass (P0-17).
	if resp.DomainVerdict == oath.VerdictPass {
		if len(cases) == 0 {
			return &resp, cases, missing, dupes, oath.NewGateError(
				oath.StatusFailed,
				oath.ReasonZeroTestSuite,
				"stdio response cannot claim domain_verdict=pass with zero cases",
				false,
				nil,
			)
		}
		for _, c := range cases {
			if c.Status != oath.CasePass {
				return &resp, cases, missing, dupes, oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonInvalidSignatureOrSchema,
					fmt.Sprintf("stdio response claims domain_verdict=pass while case %q has status %q", c.ID, c.Status),
					false,
					nil,
				)
			}
		}
	}

	// Reconcile optional aggregate counts against resp.Cases when present (P0-17).
	var actualPassed, actualFailed, actualSkipped oath.Counter
	for _, c := range cases {
		switch c.Status {
		case oath.CasePass:
			actualPassed++
		case oath.CaseFail, oath.CaseBuildFail:
			actualFailed++
		case oath.CaseSkip, oath.CaseXFail:
			actualSkipped++
		}
	}
	if resp.PassedCount != nil && *resp.PassedCount != actualPassed {
		return &resp, cases, missing, dupes, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("stdio response passed_count=%d does not match observed passing cases=%d", *resp.PassedCount, actualPassed),
			false,
			nil,
		)
	}
	if resp.FailedCount != nil && *resp.FailedCount != actualFailed {
		return &resp, cases, missing, dupes, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("stdio response failed_count=%d does not match observed failing cases=%d", *resp.FailedCount, actualFailed),
			false,
			nil,
		)
	}
	if resp.SkippedCount != nil && *resp.SkippedCount != actualSkipped {
		return &resp, cases, missing, dupes, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("stdio response skipped_count=%d does not match observed skipped cases=%d", *resp.SkippedCount, actualSkipped),
			false,
			nil,
		)
	}

	// Validate every CaseClaimLink references an existing case with consistent Satisfied (P0-17).
	for i, link := range resp.CaseClaimLinks {
		cid := strings.TrimSpace(link.CaseID)
		if cid == "" || strings.TrimSpace(link.ClaimID) == "" {
			return &resp, cases, missing, dupes, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("stdio response case_claim_links[%d] missing required case_id or claim_id", i),
				false,
				nil,
			)
		}
		obs, ok := byID[cid]
		if !ok {
			return &resp, cases, missing, dupes, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("stdio response case_claim_links[%d] references missing case %q", i, cid),
				false,
				nil,
			)
		}
		if link.Satisfied && obs.Status != oath.CasePass {
			return &resp, cases, missing, dupes, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("stdio response case_claim_links[%d] marks claim %q satisfied for non-passing case %q (status=%q)", i, link.ClaimID, cid, obs.Status),
				false,
				nil,
			)
		}
	}

	return &resp, cases, missing, dupes, nil
}

func isValidCaseOutcomeStatus(s oath.CaseOutcomeStatus) bool {
	switch s {
	case oath.CasePass, oath.CaseFail, oath.CaseSkip, oath.CaseMissing,
		oath.CaseDuplicate, oath.CaseIncomplete, oath.CaseXFail, oath.CaseXPass, oath.CaseBuildFail:
		return true
	default:
		return false
	}
}

type boundedWriter struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rem := w.limit - w.buf.Len()
	if rem <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		w.buf.Write(p[:rem])
		w.truncated = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

func (w *boundedWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]byte, w.buf.Len())
	copy(out, w.buf.Bytes())
	return out
}

func (w *boundedWriter) Truncated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
