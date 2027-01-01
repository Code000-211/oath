package forge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Code000-211/oath/pkg/oath"
)

// AtomicPushRequest specifies an atomic multi-ref conditional push over Git.
type AtomicPushRequest struct {
	Remote        string // remote URL or configured remote name (must not start with '-')
	TargetRef     string // protected target branch under refs/heads/*
	BaseOID       string // expected current OID on remote (all-zeros for initial creation)
	CandOID       string // exact pre-verified commit C (sole parent BaseOID when BaseOID != 0)
	LedgerRef     string // optional protected ledger branch under refs/heads/*
	LedgerPrevOID string // expected current ledger OID on remote (all-zeros for initial creation)
	LedgerNextOID string // new ledger commit OID
}

// AtomicPushPublisher executes hardened `git push --atomic --force-with-lease=...`
// updates over targetRef and an optional protected ledger branch (docs/SPEC.md §6).
type AtomicPushPublisher struct {
	RepoDir           string
	GitBin            string // optional; resolves absolute system git if empty
	AllowFileProtocol bool   // defaults false; enable explicitly for local bare-repo remotes
}

func (p *AtomicPushPublisher) resolveGitBin() (string, error) {
	if p.GitBin != "" {
		return p.GitBin, nil
	}
	for _, cand := range []string{"/usr/bin/git", "/bin/git", "/usr/local/bin/git"} {
		info, err := os.Stat(cand)
		if err == nil && !info.IsDir() && info.Mode().Perm()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", errors.New("forge: git binary not found at pinned paths")
}

func (p *AtomicPushPublisher) hardenedEnv() []string {
	return []string{
		"PATH=/usr/bin:/bin",
		"HOME=/nonexistent",
		"XDG_CONFIG_HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_REPLACE_REF_BASE=refs/oath-no-replace-never/",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_PAGER=cat",
		"LC_ALL=C",
		"TZ=UTC",
	}
}

func (p *AtomicPushPublisher) baseArgs() []string {
	fileProto := "never"
	if p.AllowFileProtocol {
		fileProto = "always"
	}
	return []string{
		"-C", p.RepoDir,
		"--no-replace-objects",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.autocrlf=false",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.excludesFile=/dev/null",
		"-c", "gpg.program=/dev/null",
		"-c", "protocol.file.allow=" + fileProto,
		"-c", "safe.directory=" + p.RepoDir,
	}
}

func (p *AtomicPushPublisher) runGit(ctx context.Context, gitBin string, subArgs ...string) (string, string, error) {
	args := append(p.baseArgs(), subArgs...)
	cmd := exec.CommandContext(ctx, gitBin, args...)
	cmd.Env = p.hardenedEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// PushAtomic enforces sole-parent lineage (when BaseOID is non-zero) and pushes
// targetRef (+ optional ledgerRef) atomically using --atomic and --force-with-lease.
// If EITHER lease fails on the remote, Git aborts BOTH updates atomically.
func (p *AtomicPushPublisher) PushAtomic(ctx context.Context, req AtomicPushRequest) error {
	if strings.TrimSpace(p.RepoDir) == "" {
		return errors.New("forge: AtomicPushPublisher.RepoDir is required")
	}
	absRepo, err := filepath.Abs(p.RepoDir)
	if err != nil {
		return err
	}
	pub := *p
	pub.RepoDir = absRepo

	if req.Remote == "" || strings.HasPrefix(req.Remote, "-") {
		return fmt.Errorf("forge: invalid remote %q", req.Remote)
	}
	if err := validateProtectedRefName(req.TargetRef); err != nil {
		return err
	}
	if !isValidHexOID(req.BaseOID) || !isValidHexOID(req.CandOID) {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"forge: invalid BaseOID or CandOID",
			false,
			nil,
		)
	}
	if isZeroOID(req.CandOID) {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"forge: all-zeros CandOID is forbidden (would delete protected ref)",
			false,
			nil,
		)
	}
	if strings.EqualFold(req.BaseOID, req.CandOID) {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"forge: BaseOID and CandOID must differ",
			false,
			nil,
		)
	}

	wantLedger := req.LedgerRef != ""
	if wantLedger {
		if !strings.HasPrefix(req.LedgerRef, "refs/heads/") {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("ledger ref %q must be under refs/heads/* (§2)", req.LedgerRef),
				false,
				nil,
			)
		}
		if err := validateProtectedRefName(req.LedgerRef); err != nil {
			return err
		}
		if req.LedgerRef == req.TargetRef {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"ledger ref must differ from target ref",
				false,
				nil,
			)
		}
		if !isValidHexOID(req.LedgerPrevOID) || !isValidHexOID(req.LedgerNextOID) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"forge: invalid LedgerPrevOID or LedgerNextOID",
				false,
				nil,
			)
		}
		if isZeroOID(req.LedgerNextOID) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"forge: all-zeros LedgerNextOID is forbidden (would delete protected ledger ref)",
				false,
				nil,
			)
		}
		if strings.EqualFold(req.LedgerPrevOID, req.LedgerNextOID) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"forge: LedgerPrevOID and LedgerNextOID must differ",
				false,
				nil,
			)
		}
	}

	gitBin, err := pub.resolveGitBin()
	if err != nil {
		return err
	}

	baseOID := strings.ToLower(req.BaseOID)
	candOID := strings.ToLower(req.CandOID)
	ledgerPrevOID := strings.ToLower(req.LedgerPrevOID)
	ledgerNextOID := strings.ToLower(req.LedgerNextOID)

	// Verify candidate is a commit object even on initial creation (P0-07).
	if objType, stderr, err := pub.runGit(ctx, gitBin, "cat-file", "-t", candOID); err != nil || strings.TrimSpace(objType) != "commit" {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("candidate %s is not a valid commit object (type=%q err=%v stderr=%s)", candOID, strings.TrimSpace(objType), err, strings.TrimSpace(stderr)),
			false,
			err,
		)
	}

	// Enforce sole-parent B -> C before pushing when BaseOID is non-zero (§6, R49).
	if !isZeroOID(baseOID) {
		out, stderr, err := pub.runGit(ctx, gitBin, "rev-list", "--parents", "-n", "1", candOID)
		if err != nil {
			return fmt.Errorf("forge: inspect candidate parents: %w: %s", err, strings.TrimSpace(stderr))
		}
		fields := strings.Fields(strings.TrimSpace(out))
		if len(fields) != 2 || strings.ToLower(fields[0]) != candOID || strings.ToLower(fields[1]) != baseOID {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("candidate %s does not have sole parent %s", candOID, baseOID),
				false,
				nil,
			)
		}
	}

	// Verify ledger object type and fast-forward ancestry before --force-with-lease (P0-07).
	if wantLedger {
		if objType, stderr, err := pub.runGit(ctx, gitBin, "cat-file", "-t", ledgerNextOID); err != nil || strings.TrimSpace(objType) != "commit" {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("ledger next OID %s is not a valid commit object (type=%q err=%v stderr=%s)", ledgerNextOID, strings.TrimSpace(objType), err, strings.TrimSpace(stderr)),
				false,
				err,
			)
		}
		if !isZeroOID(ledgerPrevOID) {
			if _, stderr, err := pub.runGit(ctx, gitBin, "merge-base", "--is-ancestor", ledgerPrevOID, ledgerNextOID); err != nil {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("ledger update %s -> %s is not fast-forward: %s", ledgerPrevOID, ledgerNextOID, strings.TrimSpace(stderr)),
					false,
					err,
				)
			}
		}
	}

	pushArgs := []string{
		"push",
		"--atomic",
		"--no-verify",
		fmt.Sprintf("--force-with-lease=%s:%s", req.TargetRef, baseOID),
	}
	if wantLedger {
		pushArgs = append(pushArgs,
			fmt.Sprintf("--force-with-lease=%s:%s", req.LedgerRef, ledgerPrevOID),
		)
	}
	pushArgs = append(pushArgs, "--", req.Remote, fmt.Sprintf("%s:%s", candOID, req.TargetRef))
	if wantLedger {
		pushArgs = append(pushArgs, fmt.Sprintf("%s:%s", ledgerNextOID, req.LedgerRef))
	}

	_, stderr, err := pub.runGit(ctx, gitBin, pushArgs...)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if strings.Contains(msg, "stale info") || strings.Contains(msg, "rejected") || strings.Contains(msg, "non-fast-forward") {
			return oath.NewGateError(
				oath.StatusStale,
				oath.ReasonHeadAdvanced,
				fmt.Sprintf("atomic push aborted by lease mismatch: %s", msg),
				true,
				err,
			)
		}
		return fmt.Errorf("forge: atomic push failed: %w: %s", err, msg)
	}
	return nil
}
