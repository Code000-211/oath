//! GitHub REST and GraphQL client for capability probing (`User` vs `Organization`),
//! paginated protected PR assignment resolution, and atomic GraphQL `updateRefs`
//! (`docs/SPEC.md` §6, R37-R42, R49-R51).
//!
//! Parity with `internal/forge/github.go`.

use crate::forge::types::{
    branch_name_from_ref, build_agent, do_json_request, is_valid_hex_oid, is_zero_oid,
    parse_scheme_and_host, path_escape, reject_duplicate_json_and_decode, validate_owner_repo,
    validate_protected_ref_name, HttpResponse, RepoCapabilityReport, UpdateRefsRequest,
    UpdateRefsResult, DEFAULT_GITHUB_API_URL,
};
use chrono::{DateTime, Utc};
use oath_core::jcs::{canonical_json_and_sha256, sha256_hex};
use oath_core::{
    AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState, Counter, DeploymentMode,
    GateStatus, OathError, SignerIdentity, REASON_ASSIGNMENT_INVALID,
    REASON_AUTHORITATIVE_CONFLICT, REASON_HEAD_ADVANCED, REASON_INFRA_FAULT,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_POLICY_VIOLATION, REASON_WRITER_NOT_QUALIFIED,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;

const MAX_REVIEW_PAGES: usize = 50;
const SPEC_ASSIGNMENT_START_MARKER: &str = "<!-- oath-spec-assignment";
const SPEC_ASSIGNMENT_END_MARKER: &str = "-->";

const UPDATE_REFS_MUTATION: &str = r#"mutation OathUpdateRefs($input: UpdateRefsInput!) {
  updateRefs(input: $input) {
    clientMutationId
    refUpdates {
      name
      target { oid }
    }
  }
}"#;

/// Binds PR assignment resolution to the active policy's `project_id` and
/// protected base `B`'s `parent_spec_digest` (R2-P1-3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransitionAssignmentOptions {
    pub project_id: String,
    pub parent_spec_digest: String,
}

/// Pure-Rust GitHub REST and GraphQL client over `ureq`.
#[derive(Clone)]
pub struct GitHubClient {
    pub base_url: String,
    pub graphql_url: String,
    pub token: String,
    pub owner: String,
    pub repo: String,
    pub publisher_actor: String,
    pub now_override: Option<DateTime<Utc>>,
    pub timeout: Option<Duration>,
    agent: ureq::Agent,
}

impl GitHubClient {
    pub fn new(owner: impl Into<String>, repo: impl Into<String>) -> Self {
        Self {
            base_url: DEFAULT_GITHUB_API_URL.to_string(),
            graphql_url: String::new(),
            token: String::new(),
            owner: owner.into(),
            repo: repo.into(),
            publisher_actor: String::new(),
            now_override: None,
            timeout: None,
            agent: build_agent(None),
        }
    }

    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = token.into();
        self
    }

    pub fn with_publisher_actor(mut self, actor: impl Into<String>) -> Self {
        self.publisher_actor = actor.into();
        self
    }

    pub fn with_now(mut self, now: DateTime<Utc>) -> Self {
        self.now_override = Some(now);
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self.agent = build_agent(Some(timeout));
        self
    }

    fn now_utc(&self) -> DateTime<Utc> {
        self.now_override.unwrap_or_else(Utc::now)
    }

    fn base_url(&self) -> &str {
        if self.base_url.is_empty() {
            DEFAULT_GITHUB_API_URL
        } else {
            self.base_url.trim_end_matches('/')
        }
    }

    fn graphql_url(&self) -> String {
        if !self.graphql_url.is_empty() {
            self.graphql_url.clone()
        } else {
            format!("{}/graphql", self.base_url())
        }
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
            Some(format!("Bearer {}", self.token))
        };
        do_json_request(
            &self.agent,
            method,
            url,
            &[
                ("Accept", "application/vnd.github+json"),
                ("X-GitHub-Api-Version", "2022-11-28"),
                ("User-Agent", "oath-forge/1"),
            ],
            auth.as_deref(),
            req_body,
        )
    }

    /// Queries GitHub repo metadata, classic branch protection, and rulesets,
    /// distinguishing personal `User` repos (no Merge Queue -> B1) from
    /// `Organization` repos with verified enforcement controls.
    /// Fails closed on any non-404 API or decode error.
    pub fn probe_repo_capabilities(
        &self,
        target_ref: &str,
    ) -> Result<RepoCapabilityReport, OathError> {
        validate_owner_repo(&self.owner, &self.repo)?;
        validate_protected_ref_name(target_ref)?;
        let branch = branch_name_from_ref(target_ref);

        let mut report = RepoCapabilityReport {
            forge: "github".to_string(),
            owner: self.owner.clone(),
            repo: self.repo.clone(),
            owner_type: String::new(),
            target_ref: target_ref.to_string(),
            has_merge_queue: false,
            fast_forward_only_merge: false, // GitHub PR merges always rewrite SHA
            branch_protected: false,
            block_on_outdated_branch: false,
            merge_whitelist: false,
            competing_write_paths: Vec::new(),
            recommended_mode: DeploymentMode::Observe,
            blockers: Vec::new(),
        };

        let repo_url = format!(
            "{}/repos/{}/{}",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo)
        );
        let resp = self.do_json("GET", &repo_url, None)?;
        if resp.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge/github: get repo returned HTTP {}", resp.status),
                true,
            ));
        }
        let repo: GhRepoResp = reject_duplicate_json_and_decode(&resp.body)?;
        report.owner_type = repo.owner.owner_type.clone();

        if repo.allow_merge_commit {
            report
                .competing_write_paths
                .push("pr_merge_commit_rewrites_sha".to_string());
        }
        if repo.allow_squash_merge {
            report
                .competing_write_paths
                .push("pr_squash_merge_rewrites_sha".to_string());
        }
        if repo.allow_rebase_merge {
            report
                .competing_write_paths
                .push("pr_rebase_merge_rewrites_sha".to_string());
        }

        // Classic branch protection (fail closed on non-404 errors).
        let mut classic_protected = false;
        let mut classic_direct_push_blocked = false;
        let mut classic_blocks_force_push = false;
        let mut classic_blocks_deletion = false;
        let prot_url = format!(
            "{}/repos/{}/{}/branches/{}/protection",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo),
            path_escape(branch)
        );
        match self.do_json("GET", &prot_url, None) {
            Err(_) => {
                report
                    .competing_write_paths
                    .push("branch_protection_probe_error".to_string());
                report
                    .blockers
                    .push("branch_protection_probe_error".to_string());
            }
            Ok(p) if p.status == 404 => {}
            Ok(p) if p.status != 200 => {
                let msg = format!("branch_protection_http_{}", p.status);
                report.competing_write_paths.push(msg.clone());
                report.blockers.push(msg);
            }
            Ok(p) => match reject_duplicate_json_and_decode::<GhBranchProtection>(&p.body) {
                Err(_) => {
                    report
                        .competing_write_paths
                        .push("branch_protection_decode_error".to_string());
                    report
                        .blockers
                        .push("branch_protection_decode_error".to_string());
                }
                Ok(prot) => {
                    classic_protected = true;
                    report.branch_protected = true;
                    if prot.enforce_admins.is_none_or(|ea| !ea.enabled) {
                        report
                            .competing_write_paths
                            .push("admin_bypass_enabled".to_string());
                    }
                    if let Some(fp) = prot.allow_force_pushes {
                        if fp.enabled {
                            report
                                .competing_write_paths
                                .push("force_push_allowed".to_string());
                        } else {
                            classic_blocks_force_push = true;
                        }
                    }
                    if let Some(del) = prot.allow_deletions {
                        if del.enabled {
                            report
                                .competing_write_paths
                                .push("branch_deletion_allowed".to_string());
                        } else {
                            classic_blocks_deletion = true;
                        }
                    }
                    if let Some(res) = prot.restrictions {
                        let users: Vec<String> = res.users.into_iter().map(|u| u.login).collect();
                        let teams: Vec<String> = res.teams.into_iter().map(|t| t.slug).collect();
                        let apps: Vec<String> = res.apps.into_iter().map(|a| a.slug).collect();
                        if is_only_publisher(&users, &teams, &apps, &self.publisher_actor) {
                            classic_direct_push_blocked = true;
                        } else {
                            report
                                .competing_write_paths
                                .push("direct_push_restrictions_not_publisher_only".to_string());
                        }
                    }
                    if prot
                        .required_pull_request_reviews
                        .is_none_or(|r| r.required_approving_review_count < 1)
                    {
                        report
                            .blockers
                            .push("required_pull_request_reviews_missing".to_string());
                    }
                }
            },
        }

        // Repository rulesets covering target branch (fail closed on non-404 errors).
        let rules_url = format!(
            "{}/repos/{}/{}/rules/branches/{}",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo),
            path_escape(branch)
        );
        let mut has_non_ff = classic_blocks_force_push;
        let mut has_deletion_rule = classic_blocks_deletion;
        let mut has_update_rule = false;
        let mut has_pull_request_rule = false;
        let mut has_bypass_actors = false;

        match self.do_json("GET", &rules_url, None) {
            Err(_) => {
                report
                    .competing_write_paths
                    .push("rulesets_probe_error".to_string());
                report.blockers.push("rulesets_probe_error".to_string());
            }
            Ok(r) if r.status == 404 => {}
            Ok(r) if r.status != 200 => {
                let msg = format!("rulesets_http_{}", r.status);
                report.competing_write_paths.push(msg.clone());
                report.blockers.push(msg);
            }
            Ok(r) => match reject_duplicate_json_and_decode::<Vec<GhBranchRule>>(&r.body) {
                Err(_) => {
                    report
                        .competing_write_paths
                        .push("rulesets_decode_error".to_string());
                    report.blockers.push("rulesets_decode_error".to_string());
                }
                Ok(rules) => {
                    for rule in rules {
                        if !rule.bypass_actors.is_empty() {
                            has_bypass_actors = true;
                        }
                        match rule.rule_type.as_str() {
                            "merge_queue" => report.has_merge_queue = true,
                            "non_fast_forward" => has_non_ff = true,
                            "deletion" => has_deletion_rule = true,
                            "update" => has_update_rule = true,
                            "pull_request" => {
                                has_pull_request_rule = true;
                                report.branch_protected = true;
                            }
                            _ => {}
                        }
                    }
                }
            },
        }

        if has_bypass_actors {
            report
                .competing_write_paths
                .push("ruleset_bypass_actors_present".to_string());
            report
                .blockers
                .push("ruleset_bypass_actors_present".to_string());
        }
        if !report.branch_protected {
            report
                .competing_write_paths
                .push("no_branch_protection".to_string());
            report
                .blockers
                .push("branch_protection_missing".to_string());
        }
        if !has_non_ff {
            report
                .competing_write_paths
                .push("non_fast_forward_unblocked".to_string());
        }
        if !has_deletion_rule {
            report
                .competing_write_paths
                .push("deletion_unblocked".to_string());
        }
        let ruleset_blocks_direct_push = (has_update_rule || has_pull_request_rule) && !has_bypass_actors;
        if !classic_direct_push_blocked && !ruleset_blocks_direct_push {
            report
                .competing_write_paths
                .push("direct_push_not_blocked".to_string());
            if classic_protected {
                report
                    .blockers
                    .push("direct_push_restrictions_missing".to_string());
            }
        }

        match repo.owner.owner_type.as_str() {
            "User" => {
                // Personal User repos NEVER support Merge Queue (§6).
                report.has_merge_queue = false;
                report.recommended_mode = DeploymentMode::Observe;
                report
                    .blockers
                    .push("personal_user_repo_no_merge_queue".to_string());
            }
            "Organization" => {
                if !report.has_merge_queue {
                    report.blockers.push("merge_queue_not_enabled".to_string());
                }
                if report.competing_write_paths.is_empty()
                    && report.blockers.is_empty()
                    && report.has_merge_queue
                    && report.branch_protected
                    && has_non_ff
                    && has_deletion_rule
                {
                    report.recommended_mode = DeploymentMode::Enforced;
                } else {
                    report.recommended_mode = DeploymentMode::Observe;
                }
            }
            _ => {
                report.recommended_mode = DeploymentMode::Observe;
                report.blockers.push("unknown_owner_type".to_string());
            }
        }

        report.competing_write_paths.sort();
        report.blockers.sort();
        Ok(report)
    }

    fn fetch_all_reviews(&self, pr_number: u64) -> Result<Vec<GhReviewResp>, OathError> {
        let mut reviews = Vec::new();
        let mut rev_url = format!(
            "{}/repos/{}/{}/pulls/{pr_number}/reviews?per_page=100",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo)
        );
        for page in 1..=MAX_REVIEW_PAGES + 1 {
            if page > MAX_REVIEW_PAGES {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "forge/github: PR #{pr_number} reviews exceeded hard pagination cap ({MAX_REVIEW_PAGES} pages)"
                    ),
                    false,
                ));
            }
            let resp = self.do_json("GET", &rev_url, None)?;
            if resp.status != 200 {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "forge/github: fetch PR #{pr_number} reviews page {page} returned HTTP {}",
                        resp.status
                    ),
                    true,
                ));
            }
            let page_reviews: Vec<GhReviewResp> = reject_duplicate_json_and_decode(&resp.body)?;
            reviews.extend(page_reviews);

            match parse_next_link_url(resp.link.as_deref().unwrap_or(""), self.base_url())? {
                Some(next) => rev_url = next,
                None => break,
            }
        }
        Ok(reviews)
    }

    /// Fetches PR metadata and paginated reviews from GitHub REST API and
    /// converts them into an [`AssignmentSnapshot`]. Always fails closed with
    /// `authoritative_lookup: false` on any error.
    pub fn fetch_pull_request_assignments(
        &self,
        pr_number: u64,
        target_ref: &str,
        allowed_signers: &[SignerIdentity],
    ) -> (AssignmentSnapshot, Option<OathError>) {
        match self.fetch_pull_request_assignments_inner(pr_number, target_ref, allowed_signers) {
            Ok(snap) => (snap, None),
            Err(e) => (
                AssignmentSnapshot {
                    snapshot_id: String::new(),
                    authoritative_lookup: false,
                    authoritative_absent: false,
                    assignments: None,
                },
                Some(e),
            ),
        }
    }

    fn fetch_pull_request_assignments_inner(
        &self,
        pr_number: u64,
        target_ref: &str,
        allowed_signers: &[SignerIdentity],
    ) -> Result<AssignmentSnapshot, OathError> {
        validate_owner_repo(&self.owner, &self.repo)?;
        if pr_number == 0 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge/github: invalid pr_number 0",
                false,
            ));
        }
        validate_protected_ref_name(target_ref)?;

        let pr_url = format!(
            "{}/repos/{}/{}/pulls/{pr_number}",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo)
        );
        let pr_resp = self.do_json("GET", &pr_url, None)?;
        if pr_resp.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/github: fetch PR #{pr_number} returned HTTP {}",
                    pr_resp.status
                ),
                true,
            ));
        }
        let pr: GhPRResp = reject_duplicate_json_and_decode(&pr_resp.body)?;
        if pr.state != "open" {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/github: PR #{pr_number} state is {:?}, must be open",
                    pr.state
                ),
                false,
            ));
        }
        let want_branch = branch_name_from_ref(target_ref);
        if pr.base.ref_name != want_branch {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/github: PR #{pr_number} targets base branch {:?}, want {:?}",
                    pr.base.ref_name, want_branch
                ),
                false,
            ));
        }

        let reviews = self.fetch_all_reviews(pr_number)?;
        let now = self.now_utc();
        let signer_by_principal = active_signers_map(allowed_signers, now);

        let mut latest: BTreeMap<String, GhReviewResp> = BTreeMap::new();
        let mut rev_counts: BTreeMap<String, u64> = BTreeMap::new();
        for r in reviews {
            if r.state == "COMMENTED" {
                continue;
            }
            let login = r.user.login.trim().to_ascii_lowercase();
            if login.is_empty() {
                continue;
            }
            *rev_counts.entry(login.clone()).or_insert(0) += 1;
            let replace = match latest.get(&login) {
                None => true,
                Some(prev) => {
                    r.submitted_at > prev.submitted_at
                        || (r.submitted_at == prev.submitted_at && r.id > prev.id)
                }
            };
            if replace {
                latest.insert(login, r);
            }
        }

        let project_id = format!("github.com/{}/{}", self.owner, self.repo);
        let pr_author = pr.user.login.trim().to_ascii_lowercase();
        let mut records = Vec::new();

        for (login, r) in latest {
            let signer = signer_by_principal.get(&login);
            let role = signer.map_or("unknown", |s| s.role.as_str()).to_string();
            let state = match r.state.as_str() {
                "APPROVED" => {
                    let commit_matches_head = !r.commit_id.is_empty()
                        && !pr.head.sha.is_empty()
                        && r.commit_id.eq_ignore_ascii_case(&pr.head.sha);
                    if commit_matches_head
                        && signer.is_some()
                        && login != pr_author
                        && is_human_reviewer_role(&role)
                    {
                        AssignmentState::Approved
                    } else {
                        AssignmentState::Pending
                    }
                }
                "CHANGES_REQUESTED" | "DISMISSED" => AssignmentState::Withdrawn,
                _ => AssignmentState::Pending,
            };
            let rev_num = rev_counts.get(&login).copied().unwrap_or(1);
            let pred = if rev_num > 1 {
                Some(Counter(rev_num - 1))
            } else {
                None
            };
            records.push(AssignmentRecord {
                key: AssignmentKey {
                    provider: "github".to_string(),
                    project_id: project_id.clone(),
                    target_ref: target_ref.to_string(),
                    change_id: format!("pr-{pr_number}/reviewer/{login}"),
                },
                scope: target_ref.to_string(),
                revision: Counter(rev_num),
                predecessor_revision: pred,
                state,
                actor: r.user.login,
                actor_role: role,
                event_id: format!("gh-review-{pr_number}-{}", r.id),
                parent_spec_digest: pr.base.sha.clone(),
                proposal_digest: pr.head.sha.clone(),
                canonical_delta_digest: String::new(),
                effective_spec_digest: String::new(),
                rendered_revision_hash: String::new(),
                authorization_proof: format!("github:pr#{pr_number}:review#{}:{}", r.id, r.commit_id),
                successor_revision: None,
                revoked: false,
                expires_at: None,
                recorded_at: r.submitted_at,
            });
        }

        #[derive(Serialize)]
        struct SnapInput<'a> {
            pr_number: u64,
            head_sha: &'a str,
            base_sha: &'a str,
            records: &'a [AssignmentRecord],
        }
        let (_, snap_sum) = canonical_json_and_sha256(&SnapInput {
            pr_number,
            head_sha: &pr.head.sha,
            base_sha: &pr.base.sha,
            records: &records,
        })?;

        let absent = records.is_empty();
        Ok(AssignmentSnapshot {
            snapshot_id: format!("gh-{}", &snap_sum[..16]),
            authoritative_lookup: true,
            authoritative_absent: absent,
            assignments: if absent { None } else { Some(records) },
        })
    }

    /// Fetches PR metadata and paginated reviews for a concrete `(base_oid -> cand_oid)`
    /// transition (R2-P1-2, R2-P1-3, R37-R42). Always fails closed with
    /// `authoritative_lookup: false` on any error.
    pub fn fetch_pull_request_assignments_for_transition(
        &self,
        pr_number: u64,
        target_ref: &str,
        expected_base_oid: &str,
        expected_cand_oid: &str,
        allowed_signers: &[SignerIdentity],
        opts: &TransitionAssignmentOptions,
    ) -> (AssignmentSnapshot, Option<OathError>) {
        match self.fetch_pr_assignments_for_transition_inner(
            pr_number,
            target_ref,
            expected_base_oid,
            expected_cand_oid,
            allowed_signers,
            opts,
        ) {
            Ok(snap) => (snap, None),
            Err(e) => (
                AssignmentSnapshot {
                    snapshot_id: String::new(),
                    authoritative_lookup: false,
                    authoritative_absent: false,
                    assignments: None,
                },
                Some(e),
            ),
        }
    }

    fn fetch_pr_assignments_for_transition_inner(
        &self,
        pr_number: u64,
        target_ref: &str,
        expected_base_oid: &str,
        expected_cand_oid: &str,
        allowed_signers: &[SignerIdentity],
        opts: &TransitionAssignmentOptions,
    ) -> Result<AssignmentSnapshot, OathError> {
        validate_owner_repo(&self.owner, &self.repo)?;
        if pr_number == 0 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge/github: invalid pr_number 0",
                false,
            ));
        }
        validate_protected_ref_name(target_ref)?;
        if !is_valid_hex_oid(expected_base_oid) || !is_valid_hex_oid(expected_cand_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
                "forge/github: expected_base_oid and expected_cand_oid must be valid hex commit OIDs",
                false,
            ));
        }

        let pr_url = format!(
            "{}/repos/{}/{}/pulls/{pr_number}",
            self.base_url(),
            path_escape(&self.owner),
            path_escape(&self.repo)
        );
        let pr_resp = self.do_json("GET", &pr_url, None)?;
        if pr_resp.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/github: fetch PR #{pr_number} returned HTTP {}",
                    pr_resp.status
                ),
                true,
            ));
        }
        let pr: GhPRResp = reject_duplicate_json_and_decode(&pr_resp.body)?;
        if pr.state != "open" {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/github: PR #{pr_number} state is {:?}, must be open",
                    pr.state
                ),
                false,
            ));
        }
        let want_branch = branch_name_from_ref(target_ref);
        if pr.base.ref_name != want_branch {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/github: PR #{pr_number} targets base branch {:?}, want {:?}",
                    pr.base.ref_name, want_branch
                ),
                false,
            ));
        }
        if !pr.base.sha.eq_ignore_ascii_case(expected_base_oid) {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_HEAD_ADVANCED,
                format!(
                    "forge/github: PR #{pr_number} base SHA {:?} does not match expected base {:?}",
                    pr.base.sha, expected_base_oid
                ),
                true,
            ));
        }
        if !pr.head.sha.eq_ignore_ascii_case(expected_cand_oid) {
            return Err(OathError::gate(
                GateStatus::Stale,
                REASON_OBSERVABLE_INPUTS_MISMATCH,
                format!(
                    "forge/github: PR #{pr_number} head SHA {:?} does not match expected candidate {:?}",
                    pr.head.sha, expected_cand_oid
                ),
                true,
            ));
        }

        let reviews = self.fetch_all_reviews(pr_number)?;
        let now = self.now_utc();
        let signer_by_principal = active_signers_map(allowed_signers, now);

        #[derive(Serialize)]
        struct ReviewFingerprint {
            id: i64,
            actor: String,
            state: String,
            commit_id: String,
            body_hash: String,
        }

        let mut fingerprints = Vec::new();
        let mut latest: BTreeMap<String, GhReviewResp> = BTreeMap::new();
        let mut rev_counts: BTreeMap<String, u64> = BTreeMap::new();

        for r in reviews {
            if r.state == "COMMENTED" {
                continue;
            }
            let login = r.user.login.trim().to_ascii_lowercase();
            if login.is_empty() {
                continue;
            }
            // R2-P1-2: ignore drive-by reviews from non-allowlisted accounts.
            let Some(s) = signer_by_principal.get(&login) else {
                continue;
            };
            if !is_human_reviewer_role(&s.role) {
                continue;
            }
            fingerprints.push(ReviewFingerprint {
                id: r.id,
                actor: login.clone(),
                state: r.state.clone(),
                commit_id: r.commit_id.to_ascii_lowercase(),
                body_hash: sha256_hex(r.body.as_bytes()),
            });
            *rev_counts.entry(login.clone()).or_insert(0) += 1;
            let replace = match latest.get(&login) {
                None => true,
                Some(prev) => {
                    r.submitted_at > prev.submitted_at
                        || (r.submitted_at == prev.submitted_at && r.id > prev.id)
                }
            };
            if replace {
                latest.insert(login, r);
            }
        }
        fingerprints.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.actor.cmp(&b.actor)));

        let project_id = if opts.project_id.trim().is_empty() {
            format!("github.com/{}/{}", self.owner, self.repo)
        } else {
            opts.project_id.trim().to_string()
        };
        let parent_spec = if opts.parent_spec_digest.trim().is_empty() {
            pr.base.sha.clone()
        } else {
            opts.parent_spec_digest.trim().to_string()
        };
        let pr_author = pr.user.login.trim().to_ascii_lowercase();
        let mut records = Vec::new();

        for (login, r) in latest {
            let Some(signer) = signer_by_principal.get(&login) else {
                continue;
            };
            if !is_human_reviewer_role(&signer.role) {
                continue;
            }
            let actor = if signer.principal.trim().is_empty() {
                r.user.login.clone()
            } else {
                signer.principal.clone()
            };
            let rev_num = rev_counts.get(&login).copied().unwrap_or(1);
            let pred = if rev_num > 1 {
                Some(Counter(rev_num - 1))
            } else {
                None
            };

            if let Some(blk) = parse_spec_assignment_block(&r.body)? {
                let state = match r.state.as_str() {
                    "APPROVED" => {
                        let commit_matches_head = !r.commit_id.is_empty()
                            && r.commit_id.eq_ignore_ascii_case(&pr.head.sha);
                        if commit_matches_head && login != pr_author {
                            AssignmentState::Approved
                        } else {
                            AssignmentState::Pending
                        }
                    }
                    "CHANGES_REQUESTED" | "DISMISSED" => AssignmentState::Withdrawn,
                    _ => AssignmentState::Pending,
                };
                let scope = if blk.scope.trim().is_empty() {
                    target_ref.to_string()
                } else {
                    blk.scope.trim().to_string()
                };
                records.push(AssignmentRecord {
                    key: AssignmentKey {
                        provider: "github".to_string(),
                        project_id: project_id.clone(),
                        target_ref: target_ref.to_string(),
                        change_id: format!("pr-{pr_number}/spec/{login}"),
                    },
                    scope,
                    revision: Counter(rev_num),
                    predecessor_revision: pred,
                    state,
                    actor,
                    actor_role: signer.role.clone(),
                    event_id: format!("gh-review-{pr_number}-{}", r.id),
                    parent_spec_digest: blk.parent_spec_digest.trim().to_string(),
                    proposal_digest: blk.proposal_digest.trim().to_string(),
                    canonical_delta_digest: blk.canonical_delta_digest.trim().to_string(),
                    effective_spec_digest: blk.effective_spec_digest.trim().to_string(),
                    rendered_revision_hash: blk.rendered_revision_hash.trim().to_string(),
                    authorization_proof: blk.authorization_proof.trim().to_string(),
                    successor_revision: None,
                    revoked: false,
                    expires_at: None,
                    recorded_at: r.submitted_at,
                });
                continue;
            }

            if r.state == "CHANGES_REQUESTED" {
                records.push(AssignmentRecord {
                    key: AssignmentKey {
                        provider: "github".to_string(),
                        project_id: project_id.clone(),
                        target_ref: target_ref.to_string(),
                        change_id: format!("pr-{pr_number}/review/{login}"),
                    },
                    scope: target_ref.to_string(),
                    revision: Counter(rev_num),
                    predecessor_revision: pred,
                    state: AssignmentState::Pending,
                    actor,
                    actor_role: signer.role.clone(),
                    event_id: format!("gh-review-{pr_number}-{}", r.id),
                    parent_spec_digest: parent_spec.clone(),
                    proposal_digest: pr.head.sha.clone(),
                    canonical_delta_digest: String::new(),
                    effective_spec_digest: String::new(),
                    rendered_revision_hash: String::new(),
                    authorization_proof: String::new(),
                    successor_revision: None,
                    revoked: false,
                    expires_at: None,
                    recorded_at: r.submitted_at,
                });
            }
        }

        #[derive(Serialize)]
        struct TransSnap<'a> {
            pr_number: u64,
            head_sha: String,
            base_sha: String,
            fingerprints: &'a [ReviewFingerprint],
            records: &'a [AssignmentRecord],
        }
        let (_, snap_sum) = canonical_json_and_sha256(&TransSnap {
            pr_number,
            head_sha: pr.head.sha.to_ascii_lowercase(),
            base_sha: pr.base.sha.to_ascii_lowercase(),
            fingerprints: &fingerprints,
            records: &records,
        })?;

        let absent = records.is_empty();
        Ok(AssignmentSnapshot {
            snapshot_id: format!("gh-pr-{}", &snap_sum[..16]),
            authoritative_lookup: true,
            authoritative_absent: absent,
            assignments: if absent { None } else { Some(records) },
        })
    }

    /// Executes GitHub's GraphQL `updateRefs` mutation checking expected
    /// `beforeOid` atomically for `target_ref` and optional protected `ledger_ref`.
    pub fn publish_update_refs(
        &self,
        req: &UpdateRefsRequest,
    ) -> Result<UpdateRefsResult, OathError> {
        validate_owner_repo(&self.owner, &self.repo)?;
        validate_protected_ref_name(&req.target_ref)?;
        if !is_valid_hex_oid(&req.base_oid) || !is_valid_hex_oid(&req.cand_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge/github: invalid base_oid or cand_oid",
                false,
            ));
        }
        if is_zero_oid(&req.cand_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge/github: all-zeros cand_oid is forbidden (would delete protected ref)",
                false,
            ));
        }
        if req.base_oid.eq_ignore_ascii_case(&req.cand_oid) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "forge/github: base_oid and cand_oid must differ",
                false,
            ));
        }

        let mut ref_updates = vec![serde_json::json!({
            "name": req.target_ref,
            "beforeOid": req.base_oid.to_ascii_lowercase(),
            "afterOid": req.cand_oid.to_ascii_lowercase(),
            "force": false,
        })];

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
                    "forge/github: invalid ledger_prev_oid or ledger_next_oid",
                    false,
                ));
            }
            if is_zero_oid(&req.ledger_next_oid) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "forge/github: all-zeros ledger_next_oid is forbidden (would delete protected ledger ref)",
                    false,
                ));
            }
            if req.ledger_prev_oid.eq_ignore_ascii_case(&req.ledger_next_oid) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "forge/github: ledger_prev_oid and ledger_next_oid must differ",
                    false,
                ));
            }
            ref_updates.push(serde_json::json!({
                "name": req.ledger_ref,
                "beforeOid": req.ledger_prev_oid.to_ascii_lowercase(),
                "afterOid": req.ledger_next_oid.to_ascii_lowercase(),
                "force": false,
            }));
        }

        let repo_node_id = if req.repository_node_id.is_empty() {
            let repo_url = format!(
                "{}/repos/{}/{}",
                self.base_url(),
                path_escape(&self.owner),
                path_escape(&self.repo)
            );
            let r = self.do_json("GET", &repo_url, None)?;
            if r.status != 200 {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    format!(
                        "forge/github: resolve repositoryId returned HTTP {}",
                        r.status
                    ),
                    true,
                ));
            }
            let repo: GhRepoResp = reject_duplicate_json_and_decode(&r.body)?;
            if repo.node_id.is_empty() {
                return Err(OathError::gate(
                    GateStatus::Inconclusive,
                    REASON_INFRA_FAULT,
                    "forge/github: repository node_id is empty",
                    false,
                ));
            }
            repo.node_id
        } else {
            req.repository_node_id.clone()
        };

        let mut_id = if req.client_mutation_id.is_empty() {
            format!("oath-{}", req.cand_oid[..12].to_ascii_lowercase())
        } else {
            req.client_mutation_id.clone()
        };

        let body = serde_json::to_vec(&serde_json::json!({
            "query": UPDATE_REFS_MUTATION,
            "variables": {
                "input": {
                    "repositoryId": repo_node_id,
                    "clientMutationId": mut_id,
                    "refUpdates": ref_updates,
                }
            }
        }))
        .map_err(|e| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge/github: marshal updateRefs request: {e}"),
                false,
            )
        })?;

        let gql_resp = self.do_json("POST", &self.graphql_url(), Some(&body))?;
        if gql_resp.status != 200 {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!(
                    "forge/github: updateRefs returned HTTP {}",
                    gql_resp.status
                ),
                true,
            ));
        }
        let resp: GhUpdateRefsResp = reject_duplicate_json_and_decode(&gql_resp.body)?;

        if !resp.errors.is_empty() {
            let mut msgs = Vec::with_capacity(resp.errors.len());
            let mut is_stale_cas = false;
            let mut is_auth_or_perm = false;
            for e in &resp.errors {
                msgs.push(e.message.as_str());
                let low = e.message.to_ascii_lowercase();
                if low.contains("forbidden")
                    || low.contains("unauthorized")
                    || low.contains("permission")
                    || low.contains("protected branch")
                    || low.contains("not authorized")
                    || low.contains("bad credentials")
                {
                    is_auth_or_perm = true;
                } else if low.contains("expected")
                    || low.contains("beforeoid")
                    || low.contains("stale")
                    || low.contains("fast-forward")
                    || low.contains("non-fast-forward")
                    || low.contains("conflict")
                    || low.contains("already exists")
                    || low.contains("out of date")
                {
                    is_stale_cas = true;
                }
            }
            let joined = msgs.join("; ");
            if is_auth_or_perm {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_WRITER_NOT_QUALIFIED,
                    format!("github updateRefs authorization/policy error: {joined}"),
                    false,
                ));
            }
            if is_stale_cas {
                return Err(OathError::gate(
                    GateStatus::Stale,
                    REASON_HEAD_ADVANCED,
                    format!("github updateRefs CAS/stale error: {joined}"),
                    true,
                ));
            }
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("github updateRefs GraphQL error: {joined}"),
                false,
            ));
        }

        let Some(ur) = resp.data.update_refs else {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                "forge/github: updateRefs response missing data.updateRefs",
                false,
            ));
        };

        let mut observed = BTreeMap::new();
        for ru in ur.ref_updates {
            observed.insert(ru.name, ru.target.oid.to_ascii_lowercase());
        }

        let want_cand = req.cand_oid.to_ascii_lowercase();
        let got_cand = observed
            .get(&req.target_ref)
            .cloned()
            .unwrap_or_default();
        if got_cand != want_cand {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_AUTHORITATIVE_CONFLICT,
                format!(
                    "github updateRefs target {} returned OID {got_cand:?}, want {want_cand:?}",
                    req.target_ref
                ),
                false,
            ));
        }

        let mut res = UpdateRefsResult {
            target_ref: req.target_ref.clone(),
            landed_oid: got_cand,
            ledger_ref: String::new(),
            ledger_landed_oid: String::new(),
            mutation_id: ur.client_mutation_id,
            verified_exact: true,
        };

        if want_ledger {
            let want_ledger_oid = req.ledger_next_oid.to_ascii_lowercase();
            let got_ledger = observed
                .get(&req.ledger_ref)
                .cloned()
                .unwrap_or_default();
            if got_ledger != want_ledger_oid {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_AUTHORITATIVE_CONFLICT,
                    format!(
                        "github updateRefs ledger {} returned OID {got_ledger:?}, want {want_ledger_oid:?}",
                        req.ledger_ref
                    ),
                    false,
                ));
            }
            res.ledger_ref = req.ledger_ref.clone();
            res.ledger_landed_oid = got_ledger;
        }
        Ok(res)
    }
}

fn is_human_reviewer_role(role: &str) -> bool {
    matches!(role, "maintainer" | "owner" | "publisher" | "security")
}

fn active_signers_map(
    allowed_signers: &[SignerIdentity],
    now: DateTime<Utc>,
) -> BTreeMap<String, SignerIdentity> {
    let mut map = BTreeMap::new();
    for s in allowed_signers {
        if s.revoked {
            continue;
        }
        if let Some(va) = s.valid_after
            && now < va
        {
            continue;
        }
        if let Some(vb) = s.valid_before
            && now >= vb
        {
            continue;
        }
        map.insert(s.principal.trim().to_ascii_lowercase(), s.clone());
    }
    map
}

fn is_only_publisher(users: &[String], teams: &[String], apps: &[String], publisher: &str) -> bool {
    let pub_low = publisher.trim().to_ascii_lowercase();
    if pub_low.is_empty() || !teams.is_empty() {
        return false;
    }
    if users.len() + apps.len() != 1 {
        return false;
    }
    if users.len() == 1 {
        users[0].trim().eq_ignore_ascii_case(&pub_low)
    } else {
        apps[0].trim().eq_ignore_ascii_case(&pub_low)
    }
}

pub(crate) fn parse_next_link_url(
    link_header: &str,
    base_url: &str,
) -> Result<Option<String>, OathError> {
    if link_header.trim().is_empty() {
        return Ok(None);
    }
    let (base_scheme, base_host) = parse_scheme_and_host(base_url).ok_or_else(|| {
        OathError::gate(
            GateStatus::Inconclusive,
            REASON_INFRA_FAULT,
            format!("forge/github: invalid base URL {base_url:?}"),
            false,
        )
    })?;
    for part in link_header.split(',') {
        let mut segs = part.split(';');
        let Some(first) = segs.next() else {
            continue;
        };
        let is_next = segs.any(|attr| {
            let trimmed = attr.trim();
            trimmed == r#"rel="next""# || trimmed == "rel=next"
        });
        if !is_next {
            continue;
        }
        let raw_url = first.trim();
        let Some(inner) = raw_url.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
            return Err(OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge/github: malformed Link next URL {raw_url:?}"),
                false,
            ));
        };
        let target = inner.trim();
        let (t_scheme, t_host) = parse_scheme_and_host(target).ok_or_else(|| {
            OathError::gate(
                GateStatus::Inconclusive,
                REASON_INFRA_FAULT,
                format!("forge/github: parse Link next URL {target:?}"),
                false,
            )
        })?;
        if t_scheme != base_scheme || t_host != base_host {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "forge/github: Link next URL {target:?} escapes base host {base_host:?}"
                ),
                false,
            ));
        }
        return Ok(Some(target.to_string()));
    }
    Ok(None)
}

#[derive(Debug, Default, Deserialize)]
struct GhSpecAssignmentBlock {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    parent_spec_digest: String,
    #[serde(default)]
    proposal_digest: String,
    #[serde(default)]
    effective_spec_digest: String,
    #[serde(default)]
    canonical_delta_digest: String,
    #[serde(default)]
    rendered_revision_hash: String,
    #[serde(default)]
    authorization_proof: String,
}

fn parse_spec_assignment_block(body: &str) -> Result<Option<GhSpecAssignmentBlock>, OathError> {
    let Some(start) = body.find(SPEC_ASSIGNMENT_START_MARKER) else {
        return Ok(None);
    };
    let rest = &body[start + SPEC_ASSIGNMENT_START_MARKER.len()..];
    let Some(end) = rest.find(SPEC_ASSIGNMENT_END_MARKER) else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            "unterminated oath-spec-assignment block in GitHub PR review",
            false,
        ));
    };
    if rest[end + SPEC_ASSIGNMENT_END_MARKER.len()..].contains(SPEC_ASSIGNMENT_START_MARKER) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ASSIGNMENT_INVALID,
            "multiple oath-spec-assignment blocks in a single GitHub PR review are forbidden",
            false,
        ));
    }
    let payload = rest[..end].trim();
    let blk: GhSpecAssignmentBlock =
        reject_duplicate_json_and_decode(payload.as_bytes()).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ASSIGNMENT_INVALID,
                format!("invalid oath-spec-assignment JSON block: {e}"),
                false,
            )
        })?;
    Ok(Some(blk))
}

#[derive(Debug, Default, Deserialize)]
struct GhRepoResp {
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    allow_merge_commit: bool,
    #[serde(default)]
    allow_squash_merge: bool,
    #[serde(default)]
    allow_rebase_merge: bool,
    #[serde(default)]
    owner: GhOwner,
}

#[derive(Debug, Default, Deserialize)]
struct GhOwner {
    #[serde(default, rename = "type")]
    owner_type: String,
}

#[derive(Debug, Default, Deserialize)]
struct GhBranchRule {
    #[serde(default, rename = "type")]
    rule_type: String,
    #[serde(default)]
    bypass_actors: Vec<GhBypassActor>,
}

#[derive(Debug, Default, Deserialize)]
struct GhBypassActor {
    #[serde(default)]
    #[allow(dead_code)]
    actor_id: i64,
}

#[derive(Debug, Default, Deserialize)]
struct GhEnabled {
    #[serde(default)]
    enabled: bool,
}

#[derive(Debug, Default, Deserialize)]
struct GhReqReviews {
    #[serde(default)]
    required_approving_review_count: i64,
}

#[derive(Debug, Default, Deserialize)]
struct GhLoginRef {
    #[serde(default)]
    login: String,
}

#[derive(Debug, Default, Deserialize)]
struct GhSlugRef {
    #[serde(default)]
    slug: String,
}

#[derive(Debug, Default, Deserialize)]
struct GhRestrictions {
    #[serde(default)]
    users: Vec<GhLoginRef>,
    #[serde(default)]
    teams: Vec<GhSlugRef>,
    #[serde(default)]
    apps: Vec<GhSlugRef>,
}

#[derive(Debug, Default, Deserialize)]
struct GhBranchProtection {
    #[serde(default)]
    enforce_admins: Option<GhEnabled>,
    #[serde(default)]
    required_pull_request_reviews: Option<GhReqReviews>,
    #[serde(default)]
    allow_force_pushes: Option<GhEnabled>,
    #[serde(default)]
    allow_deletions: Option<GhEnabled>,
    #[serde(default)]
    restrictions: Option<GhRestrictions>,
}

#[derive(Debug, Default, Deserialize)]
struct GhRefInfo {
    #[serde(default)]
    sha: String,
    #[serde(default, rename = "ref")]
    ref_name: String,
}

#[derive(Debug, Deserialize)]
struct GhPRResp {
    #[serde(default)]
    state: String,
    #[serde(default)]
    user: GhLoginRef,
    #[serde(default)]
    head: GhRefInfo,
    #[serde(default)]
    base: GhRefInfo,
}

#[derive(Debug, Deserialize)]
struct GhReviewResp {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    state: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    commit_id: String,
    submitted_at: DateTime<Utc>,
    #[serde(default)]
    user: GhLoginRef,
}

#[derive(Debug, Default, Deserialize)]
struct GhGraphQLError {
    #[serde(default)]
    message: String,
}

#[derive(Debug, Default, Deserialize)]
struct GhRefTarget {
    #[serde(default)]
    oid: String,
}

#[derive(Debug, Default, Deserialize)]
struct GhRefUpdateResp {
    #[serde(default)]
    name: String,
    #[serde(default)]
    target: GhRefTarget,
}

#[derive(Debug, Default, Deserialize)]
struct GhUpdateRefsData {
    #[serde(default, rename = "clientMutationId")]
    client_mutation_id: String,
    #[serde(default, rename = "refUpdates")]
    ref_updates: Vec<GhRefUpdateResp>,
}

#[derive(Debug, Default, Deserialize)]
struct GhUpdateRefsWrapper {
    #[serde(default, rename = "updateRefs")]
    update_refs: Option<GhUpdateRefsData>,
}

#[derive(Debug, Default, Deserialize)]
struct GhUpdateRefsResp {
    #[serde(default)]
    data: GhUpdateRefsWrapper,
    #[serde(default)]
    errors: Vec<GhGraphQLError>,
}
