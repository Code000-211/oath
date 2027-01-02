#!/usr/bin/env python3
"""M0 / PR 1 Reference Exporter & Deterministic Fixture Corpus Generator.

Builds the pinned Go `oath` CLI and a test-only internal exporter inside a
disposable copy of the Go module (leaving production Go sources untouched),
constructs deterministic Git fixture repositories (fixed identities & timestamps),
and exports both CLI outputs and internal Go reference observations:
  - SourceManifest, canonical bytes, manifest_digest, tree_content_digest
  - Normalized GitDiffEntry list (with raw path/target bytes in base64),
    canonical diff JSON bytes, diff_digest
  - Policy parse status & digest
  - DiffClassificationResult (class, touched_zones, spec_paths_touched,
    control_paths_touched, prohibited_findings, review_reasons,
    platform_collisions, escaping_symlinks) and sanitized findings
  - CLI stdout, stderr, exit_code for `oath check --classify-only --json`

Also verifies byte-for-byte deterministic regeneration across two independent
runs and writes `reference_env.json` and `corpus.json`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

FIXED_DATE = "2027-01-01T00:00:00Z"
FIXED_AUTHOR = "Oath Fixture"
FIXED_EMAIL = "fixture@oath.dev"

GO_EXPORTER_SRC = r'''package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

type rawDiffExport struct {
	Status              string `json:"status"`
	OldPathBase64       string `json:"old_path_base64"`
	NewPathBase64       string `json:"new_path_base64"`
	OldMode             string `json:"old_mode"`
	NewMode             string `json:"new_mode"`
	OldOID              string `json:"old_oid"`
	NewOID              string `json:"new_oid"`
	SymlinkTargetBase64 string `json:"symlink_target_base64"`
}

type exportPayload struct {
	BaseCommit               string                       `json:"base_commit,omitempty"`
	CandidateCommit          string                       `json:"candidate_commit,omitempty"`
	PolicyLoadStatus         string                       `json:"policy_load_status"`
	PolicyDigest             string                       `json:"policy_digest,omitempty"`
	PolicyError              string                       `json:"policy_error,omitempty"`
	Manifest                 *oath.SourceManifest         `json:"manifest,omitempty"`
	ManifestCanonicalBase64  string                       `json:"manifest_canonical_base64,omitempty"`
	ManifestDigest           string                       `json:"manifest_digest,omitempty"`
	TreeContentCanonicalB64  string                       `json:"tree_content_canonical_base64,omitempty"`
	TreeContentDigest        string                       `json:"tree_content_digest,omitempty"`
	ManifestError            string                       `json:"manifest_error,omitempty"`
	ManifestErrorStatus      oath.GateStatus              `json:"manifest_error_status,omitempty"`
	ManifestErrorReason      string                       `json:"manifest_error_reason,omitempty"`
	DiffEntries              []rawDiffExport              `json:"diff_entries"`
	DiffCanonicalBase64      string                       `json:"diff_canonical_base64,omitempty"`
	DiffDigest               string                       `json:"diff_digest,omitempty"`
	Classification           *oath.DiffClassificationResult `json:"classification,omitempty"`
	SanitizedFindings        []oath.DiagnosticFinding     `json:"sanitized_findings,omitempty"`
	ResolveError             string                       `json:"resolve_error,omitempty"`
}

func canonicalManifestBytes(m *oath.SourceManifest) ([]byte, error) {
	type canonicalEntry struct {
		PathBase64   string `json:"path_base64"`
		GitMode      string `json:"git_mode"`
		ObjectType   string `json:"object_type"`
		SHA256       string `json:"sha256"`
		SubmoduleOID string `json:"submodule_oid,omitempty"`
		LFSPointer   bool   `json:"lfs_pointer,omitempty"`
	}
	type canonicalManifest struct {
		CommitOID     string           `json:"commit_oid"`
		Entries       []canonicalEntry `json:"entries"`
		SchemaVersion string           `json:"schema_version"`
		TreeOID       string           `json:"tree_oid"`
	}
	cm := canonicalManifest{
		CommitOID:     m.CommitOID,
		Entries:       make([]canonicalEntry, len(m.Entries)),
		SchemaVersion: m.SchemaVersion,
		TreeOID:       m.TreeOID,
	}
	for i, e := range m.Entries {
		cm.Entries[i] = canonicalEntry{
			PathBase64:   e.PathBase64,
			GitMode:      e.GitMode,
			ObjectType:   e.ObjectType,
			SHA256:       e.SHA256,
			SubmoduleOID: e.SubmoduleOID,
			LFSPointer:   e.LFSPointer,
		}
	}
	raw, err := json.Marshal(cm)
	if err != nil {
		return nil, err
	}
	return receipt.CanonicalizeJSON(raw)
}

func canonicalTreeContentBytes(m *oath.SourceManifest) ([]byte, error) {
	type canonicalEntry struct {
		PathBase64   string `json:"path_base64"`
		GitMode      string `json:"git_mode"`
		ObjectType   string `json:"object_type"`
		SHA256       string `json:"sha256"`
		SubmoduleOID string `json:"submodule_oid,omitempty"`
		LFSPointer   bool   `json:"lfs_pointer,omitempty"`
	}
	type canonicalTree struct {
		Entries       []canonicalEntry `json:"entries"`
		SchemaVersion string           `json:"schema_version"`
		TreeOID       string           `json:"tree_oid"`
	}
	ct := canonicalTree{
		Entries:       make([]canonicalEntry, len(m.Entries)),
		SchemaVersion: m.SchemaVersion,
		TreeOID:       m.TreeOID,
	}
	for i, e := range m.Entries {
		ct.Entries[i] = canonicalEntry{
			PathBase64:   e.PathBase64,
			GitMode:      e.GitMode,
			ObjectType:   e.ObjectType,
			SHA256:       e.SHA256,
			SubmoduleOID: e.SubmoduleOID,
			LFSPointer:   e.LFSPointer,
		}
	}
	raw, err := json.Marshal(ct)
	if err != nil {
		return nil, err
	}
	return receipt.CanonicalizeJSON(raw)
}

func main() {
	repoDir := flag.String("repo", ".", "path to git repo")
	baseRev := flag.String("base", "", "base rev")
	candRev := flag.String("candidate", "", "candidate rev")
	flag.Parse()

	ctx := context.Background()
	out := exportPayload{
		PolicyLoadStatus: "absent",
		DiffEntries:      []rawDiffExport{},
	}

	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		out.ResolveError = fmt.Sprintf("open repo: %v", err)
		emit(out)
		return
	}

	candRef := *candRev
	if candRef == "" {
		candRef = "HEAD"
	}
	candOID, err := gp.RevParse(ctx, candRef)
	if err != nil {
		out.ResolveError = fmt.Sprintf("resolve candidate: %v", err)
		emit(out)
		return
	}
	out.CandidateCommit = candOID

	baseOID := candOID
	if *baseRev != "" {
		baseOID, err = gp.RevParse(ctx, *baseRev)
		if err != nil {
			out.ResolveError = fmt.Sprintf("resolve base: %v", err)
			emit(out)
			return
		}
	}
	out.BaseCommit = baseOID

	polEngine := policy.NewEngine()
	var pol *oath.Policy
	rawPol, readErr := gp.ReadBlobAt(ctx, baseOID, ".oath/policy.json")
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			out.PolicyLoadStatus = "absent"
		} else {
			out.PolicyLoadStatus = "unreadable"
			out.PolicyError = readErr.Error()
		}
	} else {
		parsed, parseErr := polEngine.ParsePolicy(rawPol)
		if parseErr != nil {
			out.PolicyLoadStatus = "malformed"
			out.PolicyError = parseErr.Error()
		} else {
			pol = parsed
			out.PolicyLoadStatus = "loaded"
			out.PolicyDigest = parsed.Digest
		}
	}

	manifest, err := gp.BuildSourceManifest(ctx, candOID, pol != nil && pol.AllowSubmodules, pol != nil && pol.AllowLFS)
	if err != nil {
		out.ManifestError = err.Error()
		var ge *oath.GateError
		if errors.As(err, &ge) {
			out.ManifestErrorStatus = ge.Status
			out.ManifestErrorReason = oath.SafeReasonCode(ge.ReasonCode)
		}
		emit(out)
		return
	}
	out.Manifest = manifest
	out.ManifestDigest = manifest.Digest
	if mb, err := canonicalManifestBytes(manifest); err == nil {
		out.ManifestCanonicalBase64 = base64.StdEncoding.EncodeToString(mb)
	}
	if td, err := gitplumb.ComputeTreeContentDigest(manifest); err == nil {
		out.TreeContentDigest = td
	}
	if tb, err := canonicalTreeContentBytes(manifest); err == nil {
		out.TreeContentCanonicalB64 = base64.StdEncoding.EncodeToString(tb)
	}

	var diffEntries []oath.GitDiffEntry
	if baseOID != candOID {
		diffEntries, err = gp.DiffTree(ctx, baseOID, candOID)
		if err != nil {
			out.ResolveError = fmt.Sprintf("diff tree: %v", err)
			emit(out)
			return
		}
	}
	sortedDiff := make([]oath.GitDiffEntry, len(diffEntries))
	copy(sortedDiff, diffEntries)
	sort.Slice(sortedDiff, func(i, j int) bool {
		if sortedDiff[i].NewPath != sortedDiff[j].NewPath {
			return sortedDiff[i].NewPath < sortedDiff[j].NewPath
		}
		if sortedDiff[i].OldPath != sortedDiff[j].OldPath {
			return sortedDiff[i].OldPath < sortedDiff[j].OldPath
		}
		return sortedDiff[i].Status < sortedDiff[j].Status
	})
	for _, d := range sortedDiff {
		out.DiffEntries = append(out.DiffEntries, rawDiffExport{
			Status:              d.Status,
			OldPathBase64:       base64.StdEncoding.EncodeToString([]byte(d.OldPath)),
			NewPathBase64:       base64.StdEncoding.EncodeToString([]byte(d.NewPath)),
			OldMode:             d.OldMode,
			NewMode:             d.NewMode,
			OldOID:              d.OldOID,
			NewOID:              d.NewOID,
			SymlinkTargetBase64: base64.StdEncoding.EncodeToString([]byte(d.SymlinkTarget)),
		})
	}
	if rawDiffJSON, err := json.Marshal(sortedDiff); err == nil {
		if canonDiff, err := receipt.CanonicalizeJSON(rawDiffJSON); err == nil {
			out.DiffCanonicalBase64 = base64.StdEncoding.EncodeToString(canonDiff)
		}
	}

	diffRes, err := polEngine.ClassifyDiff(pol, diffEntries, manifest)
	if err != nil {
		out.ResolveError = fmt.Sprintf("classify diff: %v", err)
		emit(out)
		return
	}
	out.DiffDigest = diffRes.DiffDigest
	out.Classification = diffRes

	receiptSvc := receipt.NewService()
	if diffRes.Class == oath.ChangeClassPolicyViolation {
		for _, f := range diffRes.ProhibitedFindings {
			out.SanitizedFindings = append(out.SanitizedFindings, receiptSvc.SanitizePeerFinding(f, true))
		}
	} else if diffRes.Class == oath.ChangeClassReviewRequired {
		for _, d := range diffRes.ReviewReasons {
			out.SanitizedFindings = append(out.SanitizedFindings, oath.DiagnosticFinding{
				ReasonCode: oath.SafeReasonCode(d.ReasonCode),
				Path:       d.Scope,
			})
		}
	}
	emit(out)
}

func emit(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal export: %v\n", err)
		os.Exit(1)
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		canon = raw
	}
	os.Stdout.Write(append(canon, '\n'))
}
'''


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=check)


def git_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "XDG_CONFIG_HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_AUTHOR_NAME": FIXED_AUTHOR,
        "GIT_AUTHOR_EMAIL": FIXED_EMAIL,
        "GIT_AUTHOR_DATE": FIXED_DATE,
        "GIT_COMMITTER_NAME": FIXED_AUTHOR,
        "GIT_COMMITTER_EMAIL": FIXED_EMAIL,
        "GIT_COMMITTER_DATE": FIXED_DATE,
        "LC_ALL": "C",
        "TZ": "UTC",
    }
    return env


def git(repo: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=git_env(),
        check=True,
    )
    return proc.stdout


def init_repo(path: Path, object_format: str = "sha1") -> None:
    path.mkdir(parents=True, exist_ok=True)
    args = ["init", "-b", "main"]
    if object_format != "sha1":
        args.extend(["--object-format", object_format])
    subprocess.run(["git", *args, str(path)], env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    git(path, "config", "user.name", FIXED_AUTHOR)
    git(path, "config", "user.email", FIXED_EMAIL)
    git(path, "config", "core.autocrlf", "false")


def write_file(repo: Path, rel: str, data: bytes, executable: bool = False) -> None:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    if executable:
        target.chmod(0o755)
    else:
        target.chmod(0o644)


def commit_all(repo: Path, msg: str, allow_empty: bool = False) -> str:
    git(repo, "add", "-A")
    cmd = ["commit", "-m", msg]
    if allow_empty:
        cmd.append("--allow-empty")
    git(repo, *cmd)
    return git(repo, "rev-parse", "HEAD").decode().strip()


def commit_raw_tree(repo: Path, parent: str | None, entries: list[tuple[str, str, str, bytes]], msg: str) -> str:
    """Create a commit directly via git hash-object / mktree / commit-tree so we
    can construct cross-platform collisions (case, NFD/NFC, trailing dot/space,
    symlinks, submodules, non-UTF8) cleanly even on Linux filesystems."""
    tree_nodes: dict[str, Any] = {}
    for mode, obj_type, rel_path, content in entries:
        parts = rel_path.split("/")
        cur = tree_nodes
        for seg in parts[:-1]:
            cur = cur.setdefault(seg, {})
        if obj_type == "blob":
            oid = git(repo, "hash-object", "-w", "--stdin", input_bytes=content).decode().strip()
        elif obj_type == "commit":
            oid = content.decode().strip()
        else:
            raise ValueError(f"unsupported obj_type {obj_type}")
        cur[parts[-1]] = (mode, obj_type, oid)

    def build_tree(node: dict[str, Any]) -> str:
        lines: list[bytes] = []
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                sub_oid = build_tree(val)
                lines.append(f"040000 tree {sub_oid}\t{name}\0".encode("utf-8"))
            else:
                mode, obj_type, oid = val
                lines.append(f"{mode} {obj_type} {oid}\t{name}\0".encode("utf-8"))
        return git(repo, "mktree", "-z", input_bytes=b"".join(lines)).decode().strip()

    root_tree = build_tree(tree_nodes)
    cmd = ["commit-tree", root_tree, "-m", msg]
    if parent:
        cmd.extend(["-p", parent])
    return git(repo, *cmd).decode().strip()


VALID_POLICY = json.dumps(
    {
        "schema_version": "oath.policy/v1",
        "project_id": "fixture/oath-parity",
        "target_ref": "refs/heads/main",
        "mode": "A",
        "strict_mode": False,
        "trust_epoch": "1",
        "salt": "fixture-salt-v1",
        "spec_root_prefixes": [
            ".oath/spec-chain",
            ".oath/policy.json",
            ".oath/allowed_signers",
            ".oath/revocations",
        ],
        "evidence_prefixes": [
            ".oath/evidence",
            ".oath/receipts",
            ".oath/audit",
        ],
        "allow_submodules": False,
        "allow_lfs": False,
        "allow_multi_assignment": False,
        "allow_cross_job_import": False,
        "allow_selective_reuse": False,
        "default_profile": "local",
        "required_profiles": [],
        "required_verifiers": [],
        "hard_floors": {
            "min_isolation_tier": 1,
            "require_verified_tier2": False,
            "oracle_independence": "protected_pinned",
            "evidence_kind": "go_test_json",
            "coverage_mode": "enumerated",
            "min_bound": "1",
            "replay_required": False,
            "allowed_assumptions": [],
            "allowed_axioms": [],
            "provenance_required": False,
            "freshness_required": True,
            "raw_digests_required": False,
        },
        "default_new_case_floor": {
            "min_isolation_tier": 1,
            "require_verified_tier2": False,
            "oracle_independence": "protected_pinned",
            "evidence_kind": "go_test_json",
            "coverage_mode": "enumerated",
            "min_bound": "1",
            "replay_required": False,
            "allowed_assumptions": [],
            "allowed_axioms": [],
            "provenance_required": False,
            "freshness_required": True,
            "raw_digests_required": False,
        },
        "control_patterns": ["config/*.toml", "scripts/**"],
        "required_review_quorum": "1",
        "require_personal_sig": False,
        "max_infra_retries": "1",
        "global_worker_budget": "2",
        "allow_solo_maintainer": True,
    },
    indent=2,
).encode("utf-8")


VALID_POLICY_ALLOW_LFS_SUB = json.dumps(
    {
        **json.loads(VALID_POLICY.decode("utf-8")),
        "allow_submodules": True,
        "allow_lfs": True,
    },
    indent=2,
).encode("utf-8")


LFS_POINTER = (
    b"version https://git-lfs.github.com/spec/v1\n"
    b"oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\n"
    b"size 12345\n"
)


def build_fixtures(root: Path) -> list[dict[str, Any]]:
    """Build the full deterministic fixture corpus under `root`."""
    cases: list[dict[str, Any]] = []

    def add_case(name: str, repo: Path, base: str, cand: str, desc: str, object_format: str = "sha1", extra_args: list[str] | None = None) -> None:
        cases.append({
            "name": name,
            "description": desc,
            "repo_dir": str(repo),
            "base": base,
            "candidate": cand,
            "object_format": object_format,
            "extra_args": extra_args or [],
        })

    # 1-4: The four public CLI fixtures + marker non-execution fixture
    r1 = root / "01_public_four"
    init_repo(r1)
    write_file(r1, "src/lib.rs", b"pub fn double(n: i32) -> i32 {\n    n * 2\n}\n")
    write_file(r1, "src/helper.rs", b"pub fn greet() -> &'static str {\n    \"hello world from oath parity fixture\"\n}\n")
    write_file(r1, "README.md", b"# Fixture\n")
    b1 = commit_all(r1, "base")

    # 1: Ordinary edit
    git(r1, "checkout", "-b", "ordinary", b1)
    write_file(r1, "src/lib.rs", b"pub fn double(n: i32) -> i32 {\n    n * 3\n}\n")
    c_ord = commit_all(r1, "ordinary edit")
    add_case("ordinary_edit", r1, b1, c_ord, "Ordinary source edit -> eligible/0")

    # 2: Rename + mode change
    git(r1, "checkout", "-b", "rename_mode", b1)
    (r1 / "src/helper.rs").unlink()
    write_file(r1, "src/renamed_helper.rs", b"pub fn greet() -> &'static str {\n    \"hello world from oath parity fixture\"\n}\n", executable=True)
    c_ren = commit_all(r1, "rename + mode change")
    add_case("rename_and_mode_change", r1, b1, c_ren, "Rename with executable bit change -> eligible/0")

    # 3: New Cargo.toml (control file)
    git(r1, "checkout", "-b", "new_cargo", b1)
    write_file(r1, "Cargo.toml", b"[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")
    c_cargo = commit_all(r1, "add Cargo.toml")
    add_case("new_cargo_toml", r1, b1, c_cargo, "New Cargo.toml control file -> review_required/3")

    # 4: Blank .pth file (prohibited)
    git(r1, "checkout", "-b", "blank_pth", b1)
    write_file(r1, "evil.pth", b"")
    c_pth = commit_all(r1, "add blank .pth")
    add_case("blank_pth_file", r1, b1, c_pth, "Blank .pth prohibited auto-loaded control -> policy_violation/5")

    # 5: Equal commits (B == C)
    add_case("equal_commits", r1, b1, b1, "Equal commits B == C -> eligible/0, empty diff")

    # 6: Different commits with identical tree (same tree OID, different commit OID)
    git(r1, "checkout", "-b", "same_tree", b1)
    c_same_tree = commit_all(r1, "empty commit with identical tree", allow_empty=True)
    add_case("different_commits_same_tree", r1, b1, c_same_tree, "B != C with tree(B) == tree(C): distinct manifest digest, same tree_content_digest, empty diff")

    # 7: Nonexistent candidate / base object + nonexistent symbolic ref
    add_case("nonexistent_candidate", r1, b1, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "Nonexistent candidate OID -> inconclusive/2")
    add_case("nonexistent_base", r1, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", c_ord, "Nonexistent base OID -> inconclusive/2")
    add_case("nonexistent_symbolic_ref", r1, b1, "refs/heads/does-not-exist", "Nonexistent symbolic candidate ref -> inconclusive/2 baseline_unavailable")

    # Return worktree to base so unrelated worktree state is tested
    git(r1, "checkout", "main")

    # 8: Malformed base policy (Mode A compatibility: continues with pol == nil)
    r_mal = root / "02_malformed_policy"
    init_repo(r_mal)
    write_file(r_mal, ".oath/policy.json", b"{not valid json")
    write_file(r_mal, "app.txt", b"v1\n")
    b_mal = commit_all(r_mal, "malformed policy base")
    write_file(r_mal, "app.txt", b"v2\n")
    c_mal = commit_all(r_mal, "ordinary edit under malformed policy")
    add_case("malformed_base_policy", r_mal, b_mal, c_mal, "Malformed base .oath/policy.json: Mode A fallback vs internal malformed status")

    # 9-13: Supported base policy + spec change + control pattern + candidate policy tamper + combined control+prohibited
    r_pol = root / "03_supported_policy"
    init_repo(r_pol)
    write_file(r_pol, ".oath/policy.json", VALID_POLICY)
    write_file(r_pol, ".oath/spec-chain/core.md", b"# Core Spec v1\n")
    write_file(r_pol, "src/main.go", b"package main\nfunc main() {}\n")
    write_file(r_pol, "config/app.toml", b"k = 1\n")
    b_pol = commit_all(r_pol, "supported policy base")

    # 9: Ordinary edit under supported policy
    git(r_pol, "checkout", "-b", "pol_ord", b_pol)
    write_file(r_pol, "src/main.go", b"package main\nfunc main() { _ = 1 }\n")
    c_pol_ord = commit_all(r_pol, "ordinary under policy")
    add_case("supported_policy_ordinary", r_pol, b_pol, c_pol_ord, "Supported .oath/policy.json with ordinary code edit -> eligible/0")

    # 10: Custom control pattern match (config/*.toml)
    git(r_pol, "checkout", "-b", "pol_ctrl", b_pol)
    write_file(r_pol, "config/app.toml", b"k = 2\n")
    c_pol_ctrl = commit_all(r_pol, "custom control edit")
    add_case("explicit_control_change", r_pol, b_pol, c_pol_ctrl, "Custom control pattern config/*.toml -> review_required/3")

    # 11: Spec chain change (.oath/spec-chain/core.md -> spec_unapproved_edit, NOT control!)
    git(r_pol, "checkout", "-b", "pol_spec", b_pol)
    write_file(r_pol, ".oath/spec-chain/core.md", b"# Core Spec v2\n")
    c_pol_spec = commit_all(r_pol, "spec change")
    add_case("spec_chain_change", r_pol, b_pol, c_pol_spec, "Spec-chain change -> review_required/3 with spec_unapproved_edit")

    # 12: Candidate attempts to change its own .oath/policy.json (must use B's policy, flag control+spec!)
    git(r_pol, "checkout", "-b", "pol_self_mod", b_pol)
    write_file(r_pol, ".oath/policy.json", VALID_POLICY_ALLOW_LFS_SUB)
    write_file(r_pol, "assets/big.bin", LFS_POINTER)
    c_pol_self = commit_all(r_pol, "candidate weakens own policy and adds LFS")
    add_case("candidate_policy_self_tamper", r_pol, b_pol, c_pol_self, "Candidate tries to allow LFS in C while B forbids it -> policy_violation/5")

    # 13: Combined control edit + prohibited edit (prohibited must take precedence!)
    git(r_pol, "checkout", "-b", "pol_combined", b_pol)
    write_file(r_pol, "go.mod", b"module demo\ngo 1.27\n")
    write_file(r_pol, "build.rs", b"fn main() {}\n")
    c_pol_comb = commit_all(r_pol, "control + prohibited")
    add_case("combined_control_and_prohibited", r_pol, b_pol, c_pol_comb, "Combined go.mod + build.rs -> policy_violation/5 takes precedence")

    # 14: Symlinks: escaping symlink, valid internal symlink, cross-zone symlink, symlink at control path
    git(r_pol, "checkout", "-b", "sym_escape", b_pol)
    os.symlink("../../etc/passwd", r_pol / "src/escape_link")
    c_sym_esc = commit_all(r_pol, "escaping symlink")
    add_case("escaping_symlink", r_pol, b_pol, c_sym_esc, "Escaping symlink -> policy_violation/5")

    git(r_pol, "checkout", "-b", "sym_cross_zone", b_pol)
    os.symlink("../.oath/policy.json", r_pol / "src/to_spec")
    c_sym_cz = commit_all(r_pol, "cross-zone symlink")
    add_case("cross_zone_symlink", r_pol, b_pol, c_sym_cz, "Cross-zone symlink from code_root to spec_root -> policy_violation/5")

    git(r_pol, "checkout", "-b", "sym_valid", b_pol)
    os.symlink("main.go", r_pol / "src/main_alias.go")
    c_sym_ok = commit_all(r_pol, "valid intra-zone symlink")
    add_case("valid_internal_symlink", r_pol, b_pol, c_sym_ok, "Valid intra-zone symlink in code_root -> eligible/0")

    # 15: Allowed LFS + Submodule under policy that permits both
    r_lfs = root / "04_lfs_submodule"
    init_repo(r_lfs)
    sub_oid = "1111111111111111111111111111111111111111"
    b_lfs = commit_raw_tree(
        r_lfs,
        None,
        [
            ("100644", "blob", ".oath/policy.json", VALID_POLICY_ALLOW_LFS_SUB),
            ("100644", "blob", "README.md", b"base\n"),
        ],
        "base allow lfs+sub",
    )
    c_lfs = commit_raw_tree(
        r_lfs,
        b_lfs,
        [
            ("100644", "blob", ".oath/policy.json", VALID_POLICY_ALLOW_LFS_SUB),
            ("100644", "blob", "README.md", b"base\n"),
            ("100644", "blob", "weights/model.bin", LFS_POINTER),
            ("160000", "commit", "vendor/submod", sub_oid.encode("ascii")),
        ],
        "add allowed lfs and submodule",
    )
    add_case("allowed_lfs_and_submodule", r_lfs, b_lfs, c_lfs, "Permitted LFS pointer and submodule OID under policy -> eligible/0")

    # 16: Collisions outside modified paths (case, sharp S, final sigma, NFC/NFD, Hangul, trailing dot/space)
    r_col = root / "05_collisions"
    init_repo(r_col)
    b_col = commit_raw_tree(
        r_col,
        None,
        [
            ("100644", "blob", "docs/Readme.md", b"a\n"),
            ("100644", "blob", "docs/readme.md", b"b\n"),
            ("100644", "blob", "src/ok.txt", b"v1\n"),
        ],
        "base with case collision",
    )
    c_col = commit_raw_tree(
        r_col,
        b_col,
        [
            ("100644", "blob", "docs/Readme.md", b"a\n"),
            ("100644", "blob", "docs/readme.md", b"b\n"),
            ("100644", "blob", "src/ok.txt", b"v2\n"),
        ],
        "ordinary edit while collision exists outside diff",
    )
    add_case("case_collision_outside_diff", r_col, b_col, c_col, "Case collision in manifest outside modified paths -> policy_violation/5")

    c_uni_sharp = commit_raw_tree(
        r_col,
        None,
        [
            ("100644", "blob", "straße.txt", b"a\n"),
            ("100644", "blob", "STRASSE.txt", b"b\n"),
        ],
        "sharp s collision",
    )
    add_case("unicode_sharp_s_collision", r_col, c_uni_sharp, c_uni_sharp, "Sharp S (ß vs SS) collision -> policy_violation/5")

    c_uni_sigma = commit_raw_tree(
        r_col,
        None,
        [
            ("100644", "blob", "λόγος.txt", b"a\n"),
            ("100644", "blob", "λόγοσ.txt", b"b\n"),
        ],
        "final sigma collision",
    )
    add_case("unicode_final_sigma_collision", r_col, c_uni_sigma, c_uni_sigma, "Greek final sigma (ς vs σ) collision -> policy_violation/5")

    c_uni_nfd = commit_raw_tree(
        r_col,
        None,
        [
            ("100644", "blob", "caf\u00e9.txt", b"a\n"),
            ("100644", "blob", "cafe\u0301.txt", b"b\n"),
        ],
        "nfc nfd collision",
    )
    add_case("unicode_nfc_nfd_collision", r_col, c_uni_nfd, c_uni_nfd, "Latin NFC vs NFD (é vs e+combining acute) collision -> policy_violation/5")

    c_uni_hangul = commit_raw_tree(
        r_col,
        None,
        [
            ("100644", "blob", "\ud55c.txt", b"a\n"),
            ("100644", "blob", "\u1112\u1161\u11ab.txt", b"b\n"),
        ],
        "hangul collision",
    )
    add_case("unicode_hangul_collision", r_col, c_uni_hangul, c_uni_hangul, "Hangul syllable vs Jamo NFD collision -> policy_violation/5")

    c_trail = commit_raw_tree(
        r_col,
        None,
        [
            ("100644", "blob", "notes.txt", b"a\n"),
            ("100644", "blob", "notes.txt. ", b"b\n"),
        ],
        "trailing dot space collision",
    )
    add_case("trailing_dot_space_collision", r_col, c_trail, c_trail, "Windows trailing dot/space collision -> policy_violation/5")

    # 17: SHA-256 repository with repacked objects
    r_sha256 = root / "06_sha256_packed"
    init_repo(r_sha256, object_format="sha256")
    write_file(r_sha256, "pkg/calc.rs", b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n")
    write_file(r_sha256, "pkg/same.txt", b"identical blob content\n")
    write_file(r_sha256, "pkg/dup.txt", b"identical blob content\n")
    b_256 = commit_all(r_sha256, "sha256 base")
    write_file(r_sha256, "pkg/calc.rs", b"pub fn add(a: i32, b: i32) -> i32 { a.wrapping_add(b) }\n")
    c_256 = commit_all(r_sha256, "sha256 edit")
    git(r_sha256, "repack", "-a", "-d", "-f")
    add_case("sha256_packed_ordinary", r_sha256, b_256, c_256, "SHA-256 repacked repo with deduplicated blobs -> eligible/0", object_format="sha256")

    # 18: Copy + Rename + Typechange (file <-> symlink)
    r_diff = root / "07_complex_diff"
    init_repo(r_diff)
    long_body = b"".join(f"line {i:04d}: shared deterministic content for rename/copy detection\n".encode() for i in range(40))
    write_file(r_diff, "src/orig.txt", long_body)
    write_file(r_diff, "src/totype.txt", b"regular file content\n")
    write_file(r_diff, "src/to_del.txt", b"delete me\n")
    b_diff = commit_all(r_diff, "complex diff base")
    write_file(r_diff, "src/orig.txt", long_body + b"modified tail\n")
    write_file(r_diff, "src/copied.txt", long_body)
    (r_diff / "src/totype.txt").unlink()
    os.symlink("orig.txt", r_diff / "src/totype.txt")
    (r_diff / "src/to_del.txt").unlink()
    c_diff = commit_all(r_diff, "copy + modify + typechange + delete")
    add_case("complex_diff_copy_type_del", r_diff, b_diff, c_diff, "Copy from modified source + file-to-symlink typechange + delete -> eligible/0")

    return cases


def build_go_binaries(repo_root: Path, work_dir: Path) -> tuple[Path, Path]:
    """Build production Go `oath` and test-only `oath-ref-export` in a disposable copy."""
    copy_dir = work_dir / "go-src"
    shutil.copytree(
        repo_root,
        copy_dir,
        ignore=shutil.ignore_patterns(".git", "rust", "bin", ".oath-local"),
    )
    exporter_dir = copy_dir / "cmd" / "oath-ref-export"
    exporter_dir.mkdir(parents=True, exist_ok=True)
    (exporter_dir / "main.go").write_text(GO_EXPORTER_SRC, encoding="utf-8")

    oath_bin = work_dir / "oath-go"
    exporter_bin = work_dir / "oath-ref-export"

    env = dict(os.environ)
    env["CGO_ENABLED"] = "0"
    env["GOWORK"] = "off"

    run_cmd(["go", "build", "-trimpath", "-o", str(oath_bin), "./cmd/oath"], cwd=copy_dir, env=env)
    run_cmd(["go", "build", "-trimpath", "-o", str(exporter_bin), "./cmd/oath-ref-export"], cwd=copy_dir, env=env)
    return oath_bin, exporter_bin


def evaluate_corpus(oath_bin: Path, exporter_bin: Path, fixture_root: Path) -> list[dict[str, Any]]:
    cases = build_fixtures(fixture_root)
    results: list[dict[str, Any]] = []
    for case in cases:
        cli_cmd = [
            str(oath_bin),
            "check",
            "--classify-only",
            "--repo",
            case["repo_dir"],
            "--base",
            case["base"],
            "--candidate",
            case["candidate"],
            "--json",
            *case["extra_args"],
        ]
        cli_proc = run_cmd(cli_cmd, check=False)
        exp_cmd = [
            str(exporter_bin),
            "--repo",
            case["repo_dir"],
            "--base",
            case["base"],
            "--candidate",
            case["candidate"],
        ]
        exp_proc = run_cmd(exp_cmd, check=True)

        cli_stdout_text = cli_proc.stdout.decode("utf-8")
        cli_json = json.loads(cli_stdout_text) if cli_stdout_text.strip() else None
        internal_json = json.loads(exp_proc.stdout.decode("utf-8"))

        results.append({
            "name": case["name"],
            "description": case["description"],
            "object_format": case["object_format"],
            "base": case["base"],
            "candidate": case["candidate"],
            "cli_exit_code": cli_proc.returncode,
            "cli_stdout": cli_stdout_text,
            "cli_json": cli_json,
            "internal": internal_json,
        })
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate deterministic Go reference fixtures for Oath Rust migration")
    parser.add_argument("--repo-root", type=Path, help="Path to Code000-211/oath repo root")
    parser.add_argument("--out-dir", type=Path, help="Output directory (e.g. rust/conformance/fixtures)")
    parser.add_argument("--verify-determinism", action="store_true", help="Regenerate twice and assert byte-for-byte identity")
    parser.add_argument("--materialize-only", type=Path, help="Materialize the deterministic fixture repositories into this directory and emit JSON index on stdout")
    args = parser.parse_args()

    if args.materialize_only is not None:
        mat_dir = args.materialize_only.resolve()
        cases = build_fixtures(mat_dir)
        sys.stdout.write(json.dumps(cases, indent=2, sort_keys=True) + "\n")
        return 0

    if args.repo_root is None or args.out_dir is None:
        parser.error("--repo-root and --out-dir are required unless --materialize-only is set")

    repo_root = args.repo_root.resolve()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="oath-m0-export-") as tmp:
        tmp_path = Path(tmp)
        oath_bin, exporter_bin = build_go_binaries(repo_root, tmp_path / "build")

        run1 = evaluate_corpus(oath_bin, exporter_bin, tmp_path / "fixtures_1")
        run1_bytes = (json.dumps(run1, indent=2, sort_keys=True) + "\n").encode("utf-8")

        if args.verify_determinism:
            run2 = evaluate_corpus(oath_bin, exporter_bin, tmp_path / "fixtures_2")
            run2_bytes = (json.dumps(run2, indent=2, sort_keys=True) + "\n").encode("utf-8")
            if run1_bytes != run2_bytes:
                sys.stderr.write("ERROR: Nondeterministic fixture regeneration detected!\n")
                return 1

        git_rev = run_cmd(["git", "-C", str(repo_root), "rev-parse", "HEAD"]).stdout.decode().strip()
        go_ver = run_cmd(["go", "version"]).stdout.decode().strip()
        git_ver = run_cmd(["git", "--version"]).stdout.decode().strip()
        oath_ver = run_cmd([str(oath_bin), "version"]).stdout.decode().strip()

        env_info = {
            "source_revision": git_rev,
            "oath_go_version": oath_ver,
            "go_version": go_ver,
            "git_version": git_ver,
            "platform": f"{platform.system().lower()}/{platform.machine()}",
            "cgo_enabled": 0,
            "oath_go_binary_sha256": sha256_file(oath_bin),
            "exporter_binary_sha256": sha256_file(exporter_bin),
            "fixture_count": len(run1),
            "determinism_verified": bool(args.verify_determinism),
        }

        (out_dir / "reference_env.json").write_text(json.dumps(env_info, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (out_dir / "corpus.json").write_bytes(run1_bytes)
        print(f"Exported {len(run1)} deterministic fixtures (determinism_verified={args.verify_determinism}) to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
