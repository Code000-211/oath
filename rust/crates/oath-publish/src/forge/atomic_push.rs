//! Hardened `git push --atomic --force-with-lease=...` publisher over `target_ref`
//! and an optional protected ledger branch (`docs/SPEC.md` §6, R49).
//!
//! Parity with `internal/forge/atomic_push.go`, routed through `git_core::run_hardened_git`.

use crate::forge::types::{is_valid_hex_oid, is_zero_oid, validate_protected_ref_name};
use git_core::run_hardened_git;
use oath_core::{
    GateStatus, OathError, REASON_HEAD_ADVANCED, REASON_INFRA_FAULT, REASON_POLICY_VIOLATION,
};
use std::path::{Path, PathBuf};

/// Specifies an atomic multi-ref conditional push over Git.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtomicPushRequest {
    pub remote: String, // remote URL or configured remote name (must not start with '-')
    pub target_ref: String,
    pub base_oid: String, // all-zeros for initial creation
    pub cand_oid: String, // exact pre-verified commit C (sole parent base_oid when base_oid != 0)
    pub ledger_ref: String,
    pub ledger_prev_oid: String,
    pub ledger_next_oid: String,
}

/// Executes hardened `git push --atomic --force-with-lease=...` updates over
/// `target_ref` and an optional protected ledger branch.
#[derive(Debug, Clone)]
pub struct AtomicPushPublisher {
    pub repo_dir: PathBuf,
    pub allow_file_protocol: bool,
}

impl AtomicPushPublisher {
    pub fn new(repo_dir: impl Into<PathBuf>, allow_file_protocol: bool) -> Self {
        Self {
            repo_dir: repo_dir.into(),
            allow_file_protocol,
        }
    }

    fn resolve_git_dir(&self) -> Result<PathBuf, OathError> {
        if self.repo_dir.as_os_str().to_string_lossy().trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge: AtomicPushPublisher.repo_dir is required",
                false,
            ));
        }
        let abs = std::fs::canonicalize(&self.repo_dir).map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge: resolve repo_dir {:?}: {e}", self.repo_dir),
                false,
            )
        })?;
        let dot_git = abs.join(".git");
        if dot_git.is_dir() {
            Ok(dot_git)
        } else {
            Ok(abs)
        }
    }

    fn run_git(&self, git_dir: &Path, sub_args: &[&str]) -> Result<git_core::HardenedGitOutput, OathError> {
        if self.allow_file_protocol {
            let mut full = Vec::with_capacity(sub_args.len() + 2);
            full.push("-c");
            full.push("protocol.file.allow=always");
            full.extend_from_slice(sub_args);
            Ok(run_hardened_git(git_dir, None, false, &full)?)
        } else {
            Ok(run_hardened_git(git_dir, None, false, sub_args)?)
        }
    }

    /// Enforces sole-parent lineage (when `base_oid` is non-zero), verifies commit
    /// object types and fast-forward ledger ancestry, and pushes `target_ref`
    /// (+ optional `ledger_ref`) atomically using `--atomic --force-with-lease`.
    pub fn push_atomic(&self, req: &AtomicPushRequest) -> Result<(), OathError> {
        let git_dir = self.resolve_git_dir()?;

        if req.remote.is_empty() || req.remote.starts_with('-') {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("forge: invalid remote {:?}", req.remote),
                false,
            ));
        }
        validate_protected_ref_name(&req.target_ref)?;
        if !is_valid_hex_oid(&req.base_oid) || !is_valid_hex_oid(&req.cand_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge: invalid base_oid or cand_oid",
                false,
            ));
        }
        if is_zero_oid(&req.cand_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge: all-zeros cand_oid is forbidden (would delete protected ref)",
                false,
            ));
        }
        if req.base_oid.eq_ignore_ascii_case(&req.cand_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge: base_oid and cand_oid must differ",
                false,
            ));
        }

        let want_ledger = !req.ledger_ref.is_empty();
        if want_ledger {
            if !req.ledger_ref.starts_with("refs/heads/") {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "ledger ref {:?} must be under refs/heads/* (§2)",
                        req.ledger_ref
                    ),
                    false,
                ));
            }
            validate_protected_ref_name(&req.ledger_ref)?;
            if req.ledger_ref == req.target_ref {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "ledger ref must differ from target ref",
                    false,
                ));
            }
            if !is_valid_hex_oid(&req.ledger_prev_oid) || !is_valid_hex_oid(&req.ledger_next_oid) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "forge: invalid ledger_prev_oid or ledger_next_oid",
                    false,
                ));
            }
            if is_zero_oid(&req.ledger_next_oid) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "forge: all-zeros ledger_next_oid is forbidden (would delete protected ledger ref)",
                    false,
                ));
            }
            if req.ledger_prev_oid.eq_ignore_ascii_case(&req.ledger_next_oid) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "forge: ledger_prev_oid and ledger_next_oid must differ",
                    false,
                ));
            }
        }

        let base_oid = req.base_oid.to_ascii_lowercase();
        let cand_oid = req.cand_oid.to_ascii_lowercase();
        let ledger_prev_oid = req.ledger_prev_oid.to_ascii_lowercase();
        let ledger_next_oid = req.ledger_next_oid.to_ascii_lowercase();

        // Verify candidate is a commit object even on initial creation (P0-07).
        let cat = self.run_git(&git_dir, &["cat-file", "-t", &cand_oid])?;
        let obj_type = String::from_utf8_lossy(&cat.stdout).trim().to_string();
        if !cat.status.success() || obj_type != "commit" {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "candidate {cand_oid} is not a valid commit object (type={obj_type:?} stderr={})",
                    String::from_utf8_lossy(&cat.stderr).trim()
                ),
                false,
            ));
        }

        // Enforce sole-parent B -> C before pushing when base_oid is non-zero (§6, R49).
        if !is_zero_oid(&base_oid) {
            let rev_list = self.run_git(
                &git_dir,
                &["rev-list", "--parents", "-n", "1", &cand_oid],
            )?;
            if !rev_list.status.success() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "forge: inspect candidate parents: {}",
                        String::from_utf8_lossy(&rev_list.stderr).trim()
                    ),
                    false,
                ));
            }
            let out = String::from_utf8_lossy(&rev_list.stdout);
            let fields: Vec<&str> = out.split_whitespace().collect();
            if fields.len() != 2
                || !fields[0].eq_ignore_ascii_case(&cand_oid)
                || !fields[1].eq_ignore_ascii_case(&base_oid)
            {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!("candidate {cand_oid} does not have sole parent {base_oid}"),
                    false,
                ));
            }
        }

        // Verify ledger object type and fast-forward ancestry before --force-with-lease (P0-07).
        if want_ledger {
            let lcat = self.run_git(&git_dir, &["cat-file", "-t", &ledger_next_oid])?;
            let ltype = String::from_utf8_lossy(&lcat.stdout).trim().to_string();
            if !lcat.status.success() || ltype != "commit" {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "ledger next OID {ledger_next_oid} is not a valid commit object (type={ltype:?} stderr={})",
                        String::from_utf8_lossy(&lcat.stderr).trim()
                    ),
                    false,
                ));
            }
            if !is_zero_oid(&ledger_prev_oid) {
                let mb = self.run_git(
                    &git_dir,
                    &["merge-base", "--is-ancestor", &ledger_prev_oid, &ledger_next_oid],
                )?;
                if !mb.status.success() {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        format!(
                            "ledger update {ledger_prev_oid} -> {ledger_next_oid} is not fast-forward: {}",
                            String::from_utf8_lossy(&mb.stderr).trim()
                        ),
                        false,
                    ));
                }
            }
        }

        let target_lease = format!("--force-with-lease={}:{base_oid}", req.target_ref);
        let ledger_lease = format!("--force-with-lease={}:{ledger_prev_oid}", req.ledger_ref);
        let target_spec = format!("{cand_oid}:{}", req.target_ref);
        let ledger_spec = format!("{ledger_next_oid}:{}", req.ledger_ref);

        let mut push_args = vec!["push", "--atomic", "--no-verify", &target_lease];
        if want_ledger {
            push_args.push(&ledger_lease);
        }
        push_args.push("--");
        push_args.push(&req.remote);
        push_args.push(&target_spec);
        if want_ledger {
            push_args.push(&ledger_spec);
        }

        let res = self.run_git(&git_dir, &push_args)?;
        if !res.status.success() {
            let msg = String::from_utf8_lossy(&res.stderr).trim().to_string();
            if msg.contains("stale info")
                || msg.contains("rejected")
                || msg.contains("non-fast-forward")
            {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_HEAD_ADVANCED,
                    format!("atomic push aborted by lease mismatch: {msg}"),
                    true,
                ));
            }
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge: atomic push failed: {msg}"),
                false,
            ));
        }
        Ok(())
    }
}
