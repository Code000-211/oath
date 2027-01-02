//! Forgejo v17 capability probing and exact-SHA fast-forward-only PR merge
//! with sole-parent enforcement (`docs/SPEC.md` §6, R49-R51).
//!
//! Parity with `internal/forge/forgejo.go`.

use crate::forge::types::{
    branch_name_from_ref, build_agent, do_json_request, is_valid_hex_oid, is_zero_oid,
    path_escape, reject_duplicate_json_and_decode, validate_owner_repo,
    validate_protected_ref_name, HttpResponse, MergeResult, RepoCapabilityReport,
};
use oath_core::{
    DeploymentMode, GateStatus, OathError, REASON_AUTHORITATIVE_CONFLICT, REASON_HEAD_ADVANCED,
    REASON_INFRA_FAULT, REASON_POLICY_VIOLATION,
};
use serde::Deserialize;
use std::time::Duration;

/// Pure-Rust Forgejo v17 client over `ureq`.
#[derive(Clone)]
pub struct ForgejoClient {
    pub base_url: String,
    pub token: String,
    pub owner: String,
    pub repo: String,
    pub publisher_username: String,
    pub timeout: Option<Duration>,
    agent: ureq::Agent,
}

impl ForgejoClient {
    pub fn new(
        base_url: impl Into<String>,
        owner: impl Into<String>,
        repo: impl Into<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            token: String::new(),
            owner: owner.into(),
            repo: repo.into(),
            publisher_username: String::new(),
            timeout: None,
            agent: build_agent(None),
        }
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    pub fn with_publisher_username(mut self, username: impl Into<String>) -> Self {
        self.publisher_username = username.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self.agent = build_agent(Some(timeout));
        self
    }

    fn base_url(&self) -> &str {
        self.base_url.trim_end_matches('/')
    }

    fn do_json(
        &self,
        method: &str,
        url: &str,
        req_body: Option<&[u8]>,
    ) -> Result<HttpResponse, OathError> {
        let auth = if self.token.is_empty() {
            None
        } else {
            Some(format!("token {}", self.token))
        };
        do_json_request(
            &self.agent,
            method,
            url,
            &[("Accept", "application/json"), ("User-Agent", "oath-forge/1")],
            auth.as_deref(),
            req_body,
        )
    }

    /// Inspects Forgejo v17 branch protection rules for `target_ref` and reports
    /// competing push paths and whether fast-forward-only B2 enforcement is viable.
    pub fn probe_capabilities(&self, target_ref: &str) -> Result<RepoCapabilityReport, OathError> {
        validate_owner_repo(&self.owner, &self.repo)?;
        validate_protected_ref_name(target_ref)?;
        let branch = branch_name_from_ref(target_ref);

        let mut report = RepoCapabilityReport {
            forge: "forgejo".to_string(),
            owner: self.owner.clone(),
            repo: self.repo.clone(),
            owner_type: String::new(),
            target_ref: target_ref.to_string(),
            has_merge_queue: false,
            fast_forward_only_merge: true,
            branch_protected: false,
            block_on_outdated_branch: false,
            merge_whitelist: false,
            competing_write_paths: Vec::new(),
            recommended_mode: DeploymentMode::Observe,
            blockers: Vec::new(),
        };

        let prot_url = format!(
            "{}/api/v1/repos/{}/{}/branch_protections/{}",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo),
            path_escape(branch)
        );
        let resp = self.do_json("GET", &prot_url, None)?;
        if resp.status == 404 {
            report
                .competing_write_paths
                .push("no_branch_protection".to_string());
            report
                .blockers
                .push("branch_protection_missing".to_string());
            return Ok(report);
        }
        if resp.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/forgejo: get branch protection returned HTTP {}",
                    resp.status
                ),
                true,
            ));
        }
        let bp: ForgejoBranchProtection = reject_duplicate_json_and_decode(&resp.body)?;

        report.branch_protected = true;
        report.block_on_outdated_branch = bp.block_on_outdated_branch;
        report.merge_whitelist = bp.enable_merge_whitelist;

        if !bp.block_on_outdated_branch {
            report
                .competing_write_paths
                .push("outdated_branch_merge_allowed".to_string());
            report
                .blockers
                .push("block_on_outdated_branch_disabled".to_string());
        }
        if !bp.block_on_rejected_reviews {
            report
                .competing_write_paths
                .push("rejected_reviews_not_blocking".to_string());
            report
                .blockers
                .push("block_on_rejected_reviews_disabled".to_string());
        }
        if !bp.dismiss_stale_approvals {
            report
                .competing_write_paths
                .push("stale_approvals_not_dismissed".to_string());
            report
                .blockers
                .push("dismiss_stale_approvals_disabled".to_string());
        }
        if !bp.enable_merge_whitelist {
            report
                .competing_write_paths
                .push("unrestricted_merge_path".to_string());
            report.blockers.push("merge_whitelist_disabled".to_string());
        } else if !is_strict_publisher_list(
            &bp.merge_whitelist_usernames,
            &bp.merge_whitelist_teams,
            &self.publisher_username,
        ) {
            report
                .competing_write_paths
                .push("merge_whitelist_not_publisher_only".to_string());
            report
                .blockers
                .push("merge_whitelist_not_publisher_only".to_string());
        }
        if bp.enable_push
            && (!bp.enable_push_whitelist
                || !is_strict_publisher_list(
                    &bp.push_whitelist_usernames,
                    &bp.push_whitelist_teams,
                    &self.publisher_username,
                ))
        {
            report
                .competing_write_paths
                .push("direct_push_not_publisher_only".to_string());
            report.blockers.push("direct_push_enabled".to_string());
        }
        if bp.enable_force_push
            || (bp.enable_force_push_allowlist
                && (!bp.force_push_allowlist_usernames.is_empty()
                    || !bp.force_push_allowlist_teams.is_empty()))
        {
            report
                .competing_write_paths
                .push("force_push_allowed".to_string());
            report.blockers.push("force_push_enabled".to_string());
        }

        report.competing_write_paths.sort();
        report.blockers.sort();

        if report.competing_write_paths.is_empty()
            && report.blockers.is_empty()
            && bp.block_on_outdated_branch
            && bp.enable_merge_whitelist
        {
            report.recommended_mode = DeploymentMode::Enforced;
        }
        Ok(report)
    }

    /// Verifies `expected_base_oid` and single-commit sole-parent `B -> C` via
    /// PR metadata/commits pre-merge, executes Forgejo's fast-forward-only PR
    /// merge with `head_commit_id: expected_head_oid`, then verifies both merged
    /// PR SHA and live base branch tip match `expected_head_oid`.
    pub fn merge_fast_forward_only(
        &self,
        pr_index: u64,
        expected_base_oid: &str,
        expected_head_oid: &str,
    ) -> Result<MergeResult, OathError> {
        validate_owner_repo(&self.owner, &self.repo)?;
        if pr_index == 0 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge/forgejo: invalid pr_index 0",
                false,
            ));
        }
        if !is_valid_hex_oid(expected_base_oid) || !is_valid_hex_oid(expected_head_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/forgejo: invalid expected_base_oid {expected_base_oid:?} or expected_head_oid {expected_head_oid:?}"
                ),
                false,
            ));
        }
        if is_zero_oid(expected_head_oid) || expected_base_oid.eq_ignore_ascii_case(expected_head_oid)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge/forgejo: expected_head_oid must be non-zero and differ from expected_base_oid",
                false,
            ));
        }
        let want_base = expected_base_oid.to_ascii_lowercase();
        let want_head = expected_head_oid.to_ascii_lowercase();

        let pr_url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{pr_index}",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo)
        );

        // Pre-merge metadata verification.
        let pre = self.do_json("GET", &pr_url, None)?;
        if pre.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/forgejo: pre-merge fetch PR #{pr_index} returned HTTP {}",
                    pre.status
                ),
                true,
            ));
        }
        let pre_pr: ForgejoPRResp = reject_duplicate_json_and_decode(&pre.body)?;
        if pre_pr.merged || (!pre_pr.state.is_empty() && pre_pr.state != "open") {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/forgejo: PR #{pr_index} is not open/unmerged (state={:?} merged={})",
                    pre_pr.state, pre_pr.merged
                ),
                false,
            ));
        }
        if !pre_pr.base.sha.eq_ignore_ascii_case(&want_base) {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_HEAD_ADVANCED,
                format!(
                    "forge/forgejo: PR #{pr_index} base SHA {:?} != expected {want_base:?}",
                    pre_pr.base.sha
                ),
                true,
            ));
        }
        if !pre_pr.head.sha.eq_ignore_ascii_case(&want_head) {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_HEAD_ADVANCED,
                format!(
                    "forge/forgejo: PR #{pr_index} head SHA {:?} != expected {want_head:?}",
                    pre_pr.head.sha
                ),
                true,
            ));
        }

        // Pre-merge single-commit sole-parent B -> C verification (§6).
        let commits_url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{pr_index}/commits",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo)
        );
        let c_resp = self.do_json("GET", &commits_url, None)?;
        if c_resp.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/forgejo: fetch PR #{pr_index} commits returned HTTP {}",
                    c_resp.status
                ),
                true,
            ));
        }
        let commits: Vec<ForgejoPRCommitResp> = reject_duplicate_json_and_decode(&c_resp.body)?;
        if commits.len() != 1
            || !commits[0].sha.eq_ignore_ascii_case(&want_head)
            || commits[0].parents.len() != 1
            || !commits[0].parents[0].sha.eq_ignore_ascii_case(&want_base)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/forgejo: PR #{pr_index} must contain exactly one commit {want_head} with sole parent {want_base} (got {} commits)",
                    commits.len()
                ),
                false,
            ));
        }

        let merge_url = format!(
            "{}/api/v1/repos/{}/{}/pulls/{pr_index}/merge",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo)
        );
        let merge_body = serde_json::to_vec(&serde_json::json!({
            "Do": "fast-forward-only",
            "head_commit_id": want_head,
        }))
        .map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge/forgejo: marshal merge request: {e}"),
                false,
            )
        })?;
        let m_resp = self.do_json("POST", &merge_url, Some(&merge_body))?;
        if m_resp.status == 409 || m_resp.status == 405 {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_HEAD_ADVANCED,
                format!(
                    "forgejo fast-forward-only merge PR #{pr_index} rejected (HTTP {}): {}",
                    m_resp.status,
                    String::from_utf8_lossy(&m_resp.body).trim()
                ),
                true,
            ));
        }
        if m_resp.status != 200 && m_resp.status != 204 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/forgejo: merge PR #{pr_index} returned HTTP {}: {}",
                    m_resp.status,
                    String::from_utf8_lossy(&m_resp.body).trim()
                ),
                false,
            ));
        }

        // Post-merge verification: PR merge_commit_sha AND base branch tip must equal want_head.
        let post = self.do_json("GET", &pr_url, None)?;
        if post.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/forgejo: verify merged PR #{pr_index} returned HTTP {}",
                    post.status
                ),
                true,
            ));
        }
        let pr: ForgejoPRResp = reject_duplicate_json_and_decode(&post.body)?;
        let got_sha = pr.merge_commit_sha.to_ascii_lowercase();
        if !pr.merged || got_sha != want_head {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "forgejo PR #{pr_index} merge_commit_sha={got_sha:?} (merged={}), want exact {want_head:?}",
                    pr.merged
                ),
                false,
            ));
        }

        if !pre_pr.base.ref_name.is_empty() {
            let branch_url = format!(
                "{}/api/v1/repos/{}/{}/branches/{}",
                self.base_url(),
                path_escape(&self.owner),
                path_escape(&self.repo),
                path_escape(&pre_pr.base.ref_name)
            );
            let b_resp = self.do_json("GET", &branch_url, None)?;
            if b_resp.status != 200 {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "forge/forgejo: verify post-merge branch {:?} returned HTTP {}",
                        pre_pr.base.ref_name, b_resp.status
                    ),
                    true,
                ));
            }
            let br: ForgejoBranchResp = reject_duplicate_json_and_decode(&b_resp.body)?;
            if !br.commit.id.eq_ignore_ascii_case(&want_head) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!(
                        "forgejo post-merge branch {:?} tip={:?}, want exact {want_head:?}",
                        pre_pr.base.ref_name, br.commit.id
                    ),
                    false,
                ));
            }
        }

        Ok(MergeResult {
            pr_index,
            merged: true,
            expected_head_oid: want_head,
            merge_commit_sha: got_sha,
            verified_exact: true,
        })
    }
}

fn is_strict_publisher_list(users: &[String], teams: &[String], publisher: &str) -> bool {
    let pub_low = publisher.trim().to_ascii_lowercase();
    if pub_low.is_empty() || !teams.is_empty() || users.len() != 1 {
        return false;
    }
    users[0].trim().eq_ignore_ascii_case(&pub_low)
}

#[derive(Debug, Default, Deserialize)]
struct ForgejoBranchProtection {
    #[serde(default)]
    enable_push: bool,
    #[serde(default)]
    enable_push_whitelist: bool,
    #[serde(default)]
    enable_force_push: bool,
    #[serde(default)]
    enable_force_push_allowlist: bool,
    #[serde(default)]
    force_push_allowlist_usernames: Vec<String>,
    #[serde(default)]
    force_push_allowlist_teams: Vec<String>,
    #[serde(default)]
    enable_merge_whitelist: bool,
    #[serde(default)]
    block_on_outdated_branch: bool,
    #[serde(default)]
    block_on_rejected_reviews: bool,
    #[serde(default)]
    dismiss_stale_approvals: bool,
    #[serde(default)]
    push_whitelist_usernames: Vec<String>,
    #[serde(default)]
    push_whitelist_teams: Vec<String>,
    #[serde(default)]
    merge_whitelist_usernames: Vec<String>,
    #[serde(default)]
    merge_whitelist_teams: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ForgejoRefSha {
    #[serde(default, rename = "ref")]
    ref_name: String,
    #[serde(default)]
    sha: String,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ForgejoPRResp {
    #[serde(default)]
    state: String,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    merge_commit_sha: String,
    #[serde(default)]
    base: ForgejoRefSha,
    #[serde(default)]
    head: ForgejoRefSha,
}

#[derive(Debug, Default, Deserialize)]
struct ForgejoParent {
    #[serde(default)]
    sha: String,
}

#[derive(Debug, Default, Deserialize)]
struct ForgejoPRCommitResp {
    #[serde(default)]
    sha: String,
    #[serde(default)]
    parents: Vec<ForgejoParent>,
}

#[derive(Debug, Default, Deserialize)]
struct ForgejoCommitID {
    #[serde(default)]
    id: String,
}

#[derive(Debug, Default, Deserialize)]
struct ForgejoBranchResp {
    #[serde(default)]
    commit: ForgejoCommitID,
}
