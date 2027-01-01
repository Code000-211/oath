package forge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const maxReviewPages = 50

// GitHubClient provides pure-Go stdlib REST and GraphQL operations for GitHub
// capability probing, protected PR assignment resolution, and B2 atomic updateRefs.
type GitHubClient struct {
	BaseURL        string // e.g. "https://api.github.com" or httptest.Server URL
	GraphQLURL     string // optional override; defaults to "<BaseURL>/graphql"
	Token          string
	Owner          string
	Repo           string
	PublisherActor string // optional designated publisher login/app slug for classic restrictions check
	Now            func() time.Time
	HTTPClient     *http.Client
}

func (c *GitHubClient) nowUTC() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *GitHubClient) baseURL() string {
	if c.BaseURL == "" {
		return defaultGitHubAPIURL
	}
	return strings.TrimRight(c.BaseURL, "/")
}

func (c *GitHubClient) graphqlURL() string {
	if c.GraphQLURL != "" {
		return c.GraphQLURL
	}
	return c.baseURL() + "/graphql"
}

func (c *GitHubClient) doJSON(ctx context.Context, method, fullURL string, reqBody any) (int, []byte, error) {
	var bodyReader *bytes.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "oath-forge/1")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := defaultHTTPClient(c.HTTPClient).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := readBoundedBody(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

func (c *GitHubClient) doJSONWithHeaders(ctx context.Context, method, fullURL string, reqBody any) (int, http.Header, []byte, error) {
	var bodyReader *bytes.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "oath-forge/1")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := defaultHTTPClient(c.HTTPClient).Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := readBoundedBody(resp.Body)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}

func parseNextLinkURL(linkHeader, baseURL string) (string, bool, error) {
	if strings.TrimSpace(linkHeader) == "" {
		return "", false, nil
	}
	baseParsed, err := url.Parse(baseURL)
	if err != nil {
		return "", false, err
	}
	for _, part := range strings.Split(linkHeader, ",") {
		segs := strings.Split(part, ";")
		if len(segs) < 2 {
			continue
		}
		isNext := false
		for _, attr := range segs[1:] {
			trimmed := strings.TrimSpace(attr)
			if trimmed == `rel="next"` || trimmed == "rel=next" {
				isNext = true
				break
			}
		}
		if !isNext {
			continue
		}
		rawURL := strings.TrimSpace(segs[0])
		if !strings.HasPrefix(rawURL, "<") || !strings.HasSuffix(rawURL, ">") {
			return "", false, fmt.Errorf("forge/github: malformed Link next URL %q", rawURL)
		}
		target := strings.TrimSpace(rawURL[1 : len(rawURL)-1])
		parsed, err := url.Parse(target)
		if err != nil {
			return "", false, fmt.Errorf("forge/github: parse Link next URL: %w", err)
		}
		if !strings.EqualFold(parsed.Scheme, baseParsed.Scheme) || !strings.EqualFold(parsed.Host, baseParsed.Host) {
			return "", false, fmt.Errorf("forge/github: Link next URL %q escapes base host %q", target, baseParsed.Host)
		}
		return target, true, nil
	}
	return "", false, nil
}

type ghRepoResp struct {
	NodeID           string `json:"node_id"`
	Name             string `json:"name"`
	FullName         string `json:"full_name"`
	Private          bool   `json:"private"`
	DefaultBranch    string `json:"default_branch"`
	AllowMergeCommit bool   `json:"allow_merge_commit"`
	AllowSquashMerge bool   `json:"allow_squash_merge"`
	AllowRebaseMerge bool   `json:"allow_rebase_merge"`
	Owner            struct {
		Login string `json:"login"`
		Type  string `json:"type"` // "User" or "Organization"
	} `json:"owner"`
}

type ghBranchRule struct {
	Type         string `json:"type"`
	BypassActors []struct {
		ActorID    int64  `json:"actor_id"`
		ActorType  string `json:"actor_type"`
		BypassMode string `json:"bypass_mode"`
	} `json:"bypass_actors"`
}

type ghBranchProtection struct {
	EnforceAdmins *struct {
		Enabled bool `json:"enabled"`
	} `json:"enforce_admins"`
	RequiredPullRequestReviews *struct {
		RequiredApprovingReviewCount int `json:"required_approving_review_count"`
	} `json:"required_pull_request_reviews"`
	AllowForcePushes *struct {
		Enabled bool `json:"enabled"`
	} `json:"allow_force_pushes"`
	AllowDeletions *struct {
		Enabled bool `json:"enabled"`
	} `json:"allow_deletions"`
	Restrictions *struct {
		Users []struct {
			Login string `json:"login"`
		} `json:"users"`
		Teams []struct {
			Slug string `json:"slug"`
		} `json:"teams"`
		Apps []struct {
			Slug string `json:"slug"`
		} `json:"apps"`
	} `json:"restrictions"`
}

func isOnlyPublisher(users, teams, apps []string, publisher string) bool {
	pub := strings.ToLower(strings.TrimSpace(publisher))
	if pub == "" || len(teams) > 0 {
		return false
	}
	total := len(users) + len(apps)
	if total != 1 {
		return false
	}
	if len(users) == 1 {
		return strings.EqualFold(strings.TrimSpace(users[0]), pub)
	}
	return strings.EqualFold(strings.TrimSpace(apps[0]), pub)
}

// ProbeRepoCapabilities queries GitHub repo metadata, branch protection, and
// rulesets, distinguishing personal User repos (no Merge Queue -> B1) from
// Organization repos with verified enforcement controls (docs/SPEC.md §6, R49).
// Fails closed (blocker + ModeObserve) on any non-404 API or decode error.
func (c *GitHubClient) ProbeRepoCapabilities(ctx context.Context, targetRef string) (*RepoCapabilityReport, error) {
	if err := validateOwnerRepo(c.Owner, c.Repo); err != nil {
		return nil, err
	}
	if err := validateProtectedRefName(targetRef); err != nil {
		return nil, err
	}
	branch := branchNameFromRef(targetRef)
	report := &RepoCapabilityReport{
		Forge:                "github",
		Owner:                c.Owner,
		Repo:                 c.Repo,
		TargetRef:            targetRef,
		FastForwardOnlyMerge: false, // GitHub PR merges always rewrite SHA (merge/squash/rebase)
		RecommendedMode:      oath.ModeObserve,
	}

	repoURL := fmt.Sprintf("%s/repos/%s/%s", c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo))
	code, data, err := c.doJSON(ctx, http.MethodGet, repoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("forge/github: get repo: %w", err)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("forge/github: get repo returned HTTP %d", code)
	}
	var repo ghRepoResp
	if err := rejectDuplicateJSONAndDecode(data, &repo); err != nil {
		return nil, fmt.Errorf("forge/github: decode repo: %w", err)
	}
	report.OwnerType = repo.Owner.Type

	// Check SHA-rewriting PR merge methods enabled on the repo.
	if repo.AllowMergeCommit {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "pr_merge_commit_rewrites_sha")
	}
	if repo.AllowSquashMerge {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "pr_squash_merge_rewrites_sha")
	}
	if repo.AllowRebaseMerge {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "pr_rebase_merge_rewrites_sha")
	}

	// Inspect classic branch protection (fail closed on non-404 errors).
	classicProtected := false
	classicDirectPushBlocked := false
	classicBlocksForcePush := false
	classicBlocksDeletion := false
	protURL := fmt.Sprintf("%s/repos/%s/%s/branches/%s/protection",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), url.PathEscape(branch))
	protCode, protData, protErr := c.doJSON(ctx, http.MethodGet, protURL, nil)
	switch {
	case protErr != nil:
		report.CompetingWritePaths = append(report.CompetingWritePaths, "branch_protection_probe_error")
		report.Blockers = append(report.Blockers, "branch_protection_probe_error")
	case protCode == http.StatusNotFound:
		// Legitimate absence of classic branch protection.
	case protCode != http.StatusOK:
		report.CompetingWritePaths = append(report.CompetingWritePaths, fmt.Sprintf("branch_protection_http_%d", protCode))
		report.Blockers = append(report.Blockers, fmt.Sprintf("branch_protection_http_%d", protCode))
	default:
		var prot ghBranchProtection
		if decErr := rejectDuplicateJSONAndDecode(protData, &prot); decErr != nil {
			report.CompetingWritePaths = append(report.CompetingWritePaths, "branch_protection_decode_error")
			report.Blockers = append(report.Blockers, "branch_protection_decode_error")
		} else {
			classicProtected = true
			report.BranchProtected = true
			if prot.EnforceAdmins == nil || !prot.EnforceAdmins.Enabled {
				report.CompetingWritePaths = append(report.CompetingWritePaths, "admin_bypass_enabled")
			}
			if prot.AllowForcePushes != nil && prot.AllowForcePushes.Enabled {
				report.CompetingWritePaths = append(report.CompetingWritePaths, "force_push_allowed")
			} else if prot.AllowForcePushes != nil && !prot.AllowForcePushes.Enabled {
				classicBlocksForcePush = true
			}
			if prot.AllowDeletions != nil && prot.AllowDeletions.Enabled {
				report.CompetingWritePaths = append(report.CompetingWritePaths, "branch_deletion_allowed")
			} else if prot.AllowDeletions != nil && !prot.AllowDeletions.Enabled {
				classicBlocksDeletion = true
			}
			if prot.Restrictions != nil {
				users := make([]string, 0, len(prot.Restrictions.Users))
				for _, u := range prot.Restrictions.Users {
					users = append(users, u.Login)
				}
				teams := make([]string, 0, len(prot.Restrictions.Teams))
				for _, t := range prot.Restrictions.Teams {
					teams = append(teams, t.Slug)
				}
				apps := make([]string, 0, len(prot.Restrictions.Apps))
				for _, a := range prot.Restrictions.Apps {
					apps = append(apps, a.Slug)
				}
				if isOnlyPublisher(users, teams, apps, c.PublisherActor) {
					classicDirectPushBlocked = true
				} else {
					report.CompetingWritePaths = append(report.CompetingWritePaths, "direct_push_restrictions_not_publisher_only")
				}
			}
			if prot.RequiredPullRequestReviews == nil || prot.RequiredPullRequestReviews.RequiredApprovingReviewCount < 1 {
				report.Blockers = append(report.Blockers, "required_pull_request_reviews_missing")
			}
		}
	}

	// Inspect repository rulesets covering target branch (fail closed on non-404 errors).
	rulesURL := fmt.Sprintf("%s/repos/%s/%s/rules/branches/%s",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), url.PathEscape(branch))
	rulesCode, rulesData, rulesErr := c.doJSON(ctx, http.MethodGet, rulesURL, nil)
	hasNonFF := classicBlocksForcePush
	hasDeletionRule := classicBlocksDeletion
	hasUpdateRule := false
	hasPullRequestRule := false
	hasBypassActors := false
	switch {
	case rulesErr != nil:
		report.CompetingWritePaths = append(report.CompetingWritePaths, "rulesets_probe_error")
		report.Blockers = append(report.Blockers, "rulesets_probe_error")
	case rulesCode == http.StatusNotFound:
		// Legitimate absence of rulesets.
	case rulesCode != http.StatusOK:
		report.CompetingWritePaths = append(report.CompetingWritePaths, fmt.Sprintf("rulesets_http_%d", rulesCode))
		report.Blockers = append(report.Blockers, fmt.Sprintf("rulesets_http_%d", rulesCode))
	default:
		var rules []ghBranchRule
		if decErr := rejectDuplicateJSONAndDecode(rulesData, &rules); decErr != nil {
			report.CompetingWritePaths = append(report.CompetingWritePaths, "rulesets_decode_error")
			report.Blockers = append(report.Blockers, "rulesets_decode_error")
		} else {
			for _, r := range rules {
				if len(r.BypassActors) > 0 {
					hasBypassActors = true
				}
				switch r.Type {
				case "merge_queue":
					report.HasMergeQueue = true
				case "non_fast_forward":
					hasNonFF = true
				case "deletion":
					hasDeletionRule = true
				case "update":
					hasUpdateRule = true
				case "pull_request":
					hasPullRequestRule = true
					report.BranchProtected = true
				}
			}
		}
	}

	if hasBypassActors {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "ruleset_bypass_actors_present")
		report.Blockers = append(report.Blockers, "ruleset_bypass_actors_present")
	}
	if !report.BranchProtected {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "no_branch_protection")
		report.Blockers = append(report.Blockers, "branch_protection_missing")
	}
	if !hasNonFF {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "non_fast_forward_unblocked")
	}
	if !hasDeletionRule {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "deletion_unblocked")
	}
	rulesetBlocksDirectPush := (hasUpdateRule || hasPullRequestRule) && !hasBypassActors
	if !classicDirectPushBlocked && !rulesetBlocksDirectPush {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "direct_push_not_blocked")
		if classicProtected {
			report.Blockers = append(report.Blockers, "direct_push_restrictions_missing")
		}
	}

	switch repo.Owner.Type {
	case "User":
		// Personal User repositories NEVER support Merge Queue or fast-forward-only PR merge (§6).
		report.HasMergeQueue = false
		report.RecommendedMode = oath.ModeObserve
		report.Blockers = append(report.Blockers, "personal_user_repo_no_merge_queue")
	case "Organization":
		if !report.HasMergeQueue {
			report.Blockers = append(report.Blockers, "merge_queue_not_enabled")
		}
		if len(report.CompetingWritePaths) == 0 && len(report.Blockers) == 0 && report.HasMergeQueue && report.BranchProtected && hasNonFF && hasDeletionRule {
			report.RecommendedMode = oath.ModeEnforced
		} else {
			report.RecommendedMode = oath.ModeObserve
		}
	default:
		report.RecommendedMode = oath.ModeObserve
		report.Blockers = append(report.Blockers, "unknown_owner_type")
	}

	sort.Strings(report.CompetingWritePaths)
	sort.Strings(report.Blockers)
	return report, nil
}

type ghPRResp struct {
	Number  int    `json:"number"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
	HTMLURL string `json:"html_url"`
	User    struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		SHA string `json:"sha"`
		Ref string `json:"ref"`
	} `json:"head"`
	Base struct {
		SHA string `json:"sha"`
		Ref string `json:"ref"`
	} `json:"base"`
	UpdatedAt time.Time `json:"updated_at"`
}

type ghReviewResp struct {
	ID          int64     `json:"id"`
	State       string    `json:"state"` // "APPROVED", "CHANGES_REQUESTED", "COMMENTED", "DISMISSED"
	Body        string    `json:"body"`
	CommitID    string    `json:"commit_id"`
	SubmittedAt time.Time `json:"submitted_at"`
	User        struct {
		Login string `json:"login"`
	} `json:"user"`
}

type ghSpecAssignmentBlock struct {
	Scope                string `json:"scope"`
	ParentSpecDigest     string `json:"parent_spec_digest"`
	ProposalDigest       string `json:"proposal_digest"`
	EffectiveSpecDigest  string `json:"effective_spec_digest"`
	CanonicalDeltaDigest string `json:"canonical_delta_digest"`
	RenderedRevisionHash string `json:"rendered_revision_hash"`
	AuthorizationProof   string `json:"authorization_proof"`
}

const (
	specAssignmentStartMarker = "<!-- oath-spec-assignment"
	specAssignmentEndMarker   = "-->"
)

func parseSpecAssignmentBlock(body string) (*ghSpecAssignmentBlock, bool, error) {
	start := strings.Index(body, specAssignmentStartMarker)
	if start < 0 {
		return nil, false, nil
	}
	rest := body[start+len(specAssignmentStartMarker):]
	end := strings.Index(rest, specAssignmentEndMarker)
	if end < 0 {
		return nil, true, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, "unterminated oath-spec-assignment block in GitHub PR review", false, nil)
	}
	// Reject multiple oath-spec-assignment blocks in one review body fail-closed (R2-P2-3).
	if strings.Contains(rest[end+len(specAssignmentEndMarker):], specAssignmentStartMarker) {
		return nil, true, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, "multiple oath-spec-assignment blocks in a single GitHub PR review are forbidden", false, nil)
	}
	payload := strings.TrimSpace(rest[:end])
	var blk ghSpecAssignmentBlock
	if err := rejectDuplicateJSONAndDecode([]byte(payload), &blk); err != nil {
		return nil, true, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssignmentInvalid, fmt.Sprintf("invalid oath-spec-assignment JSON block: %v", err), false, err)
	}
	return &blk, true, nil
}

// FetchPullRequestAssignments fetches PR metadata and reviews from GitHub REST API
// and converts them into an oath.AssignmentSnapshot.
// Fails closed with AuthoritativeLookup: false on ANY HTTP/API/parse error!
func (c *GitHubClient) FetchPullRequestAssignments(
	ctx context.Context,
	prNumber int,
	targetRef string,
	allowedSigners []oath.SignerIdentity,
) (oath.AssignmentSnapshot, error) {
	failClosed := oath.AssignmentSnapshot{
		AuthoritativeLookup: false,
		AuthoritativeAbsent: false,
	}
	if err := validateOwnerRepo(c.Owner, c.Repo); err != nil {
		return failClosed, err
	}
	if prNumber <= 0 {
		return failClosed, fmt.Errorf("forge/github: invalid prNumber %d", prNumber)
	}
	if err := validateProtectedRefName(targetRef); err != nil {
		return failClosed, err
	}

	prURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prNumber)
	prCode, prData, err := c.doJSON(ctx, http.MethodGet, prURL, nil)
	if err != nil {
		return failClosed, fmt.Errorf("forge/github: fetch PR #%d: %w", prNumber, err)
	}
	if prCode != http.StatusOK {
		return failClosed, fmt.Errorf("forge/github: fetch PR #%d returned HTTP %d", prNumber, prCode)
	}
	var pr ghPRResp
	if err := rejectDuplicateJSONAndDecode(prData, &pr); err != nil {
		return failClosed, fmt.Errorf("forge/github: decode PR #%d: %w", prNumber, err)
	}
	if pr.State != "open" {
		return failClosed, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge/github: PR #%d state is %q, must be open", prNumber, pr.State),
			false,
			nil,
		)
	}
	wantBranch := branchNameFromRef(targetRef)
	if pr.Base.Ref != wantBranch {
		return failClosed, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge/github: PR #%d targets base branch %q, want %q", prNumber, pr.Base.Ref, wantBranch),
			false,
			nil,
		)
	}

	// Paginate through all review pages via Link: rel="next" with a hard safety cap (P0-09).
	var reviews []ghReviewResp
	revURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews?per_page=100",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prNumber)
	for page := 1; ; page++ {
		if page > maxReviewPages {
			return failClosed, oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonInfraFault,
				fmt.Sprintf("forge/github: PR #%d reviews exceeded hard pagination cap (%d pages)", prNumber, maxReviewPages),
				false,
				nil,
			)
		}
		revCode, revHeaders, revData, err := c.doJSONWithHeaders(ctx, http.MethodGet, revURL, nil)
		if err != nil {
			return failClosed, fmt.Errorf("forge/github: fetch PR #%d reviews page %d: %w", prNumber, page, err)
		}
		if revCode != http.StatusOK {
			return failClosed, fmt.Errorf("forge/github: fetch PR #%d reviews page %d returned HTTP %d", prNumber, page, revCode)
		}
		var pageReviews []ghReviewResp
		if err := rejectDuplicateJSONAndDecode(revData, &pageReviews); err != nil {
			return failClosed, fmt.Errorf("forge/github: decode PR #%d reviews page %d: %w", prNumber, page, err)
		}
		reviews = append(reviews, pageReviews...)

		nextURL, hasNext, err := parseNextLinkURL(revHeaders.Get("Link"), c.baseURL())
		if err != nil {
			return failClosed, fmt.Errorf("forge/github: PR #%d reviews pagination: %w", prNumber, err)
		}
		if !hasNext {
			break
		}
		revURL = nextURL
	}

	now := c.nowUTC()
	// Build allowlist map from non-revoked, currently valid allowedSigners (P0-09).
	signerByPrincipal := make(map[string]oath.SignerIdentity, len(allowedSigners))
	for _, s := range allowedSigners {
		if s.Revoked {
			continue
		}
		if s.ValidAfter != nil && now.Before(*s.ValidAfter) {
			continue
		}
		if s.ValidBefore != nil && !now.Before(*s.ValidBefore) {
			continue
		}
		signerByPrincipal[strings.ToLower(strings.TrimSpace(s.Principal))] = s
	}

	// Keep the latest review and chronological count per reviewer.
	latest := make(map[string]ghReviewResp)
	revCounts := make(map[string]oath.Counter)
	for _, r := range reviews {
		if r.State == "COMMENTED" {
			continue
		}
		login := strings.ToLower(strings.TrimSpace(r.User.Login))
		if login == "" {
			continue
		}
		revCounts[login]++
		prev, exists := latest[login]
		if !exists || r.SubmittedAt.After(prev.SubmittedAt) || (r.SubmittedAt.Equal(prev.SubmittedAt) && r.ID > prev.ID) {
			latest[login] = r
		}
	}

	var logins []string
	for login := range latest {
		logins = append(logins, login)
	}
	sort.Strings(logins)

	projectID := fmt.Sprintf("github.com/%s/%s", c.Owner, c.Repo)
	var records []oath.AssignmentRecord
	prAuthor := strings.ToLower(strings.TrimSpace(pr.User.Login))

	for _, login := range logins {
		r := latest[login]
		signer, authorized := signerByPrincipal[login]
		role := "unknown"
		if authorized {
			role = signer.Role
		}
		state := oath.AssignmentPending
		switch r.State {
		case "APPROVED":
			// Require exact commit match to PR head SHA, non-self approval, and authorized reviewer role (P0-09).
			commitMatchesHead := r.CommitID != "" && pr.Head.SHA != "" && strings.EqualFold(r.CommitID, pr.Head.SHA)
			if commitMatchesHead && authorized && login != prAuthor && (role == "maintainer" || role == "owner" || role == "publisher" || role == "security") {
				state = oath.AssignmentApproved
			}
		case "CHANGES_REQUESTED", "DISMISSED":
			state = oath.AssignmentWithdrawn
		}

		// Per-reviewer scoped assignment key and revision number (never chaining unrelated reviewers).
		revNum := revCounts[login]
		var pred *oath.Counter
		if revNum > 1 {
			p := revNum - 1
			pred = &p
		}
		key := oath.AssignmentKey{
			Provider:  "github",
			ProjectID: projectID,
			TargetRef: targetRef,
			ChangeID:  fmt.Sprintf("pr-%d/reviewer/%s", prNumber, login),
		}
		records = append(records, oath.AssignmentRecord{
			Key:                 key,
			Scope:               targetRef,
			Revision:            revNum,
			PredecessorRevision: pred,
			State:               state,
			Actor:               r.User.Login,
			ActorRole:           role,
			EventID:             fmt.Sprintf("gh-review-%d-%d", prNumber, r.ID),
			ParentSpecDigest:    pr.Base.SHA,
			ProposalDigest:      pr.Head.SHA,
			AuthorizationProof:  fmt.Sprintf("github:pr#%d:review#%d:%s", prNumber, r.ID, r.CommitID),
			RecordedAt:          r.SubmittedAt,
		})
	}

	// Deterministic snapshot ID from canonical JSON of PR + converted records.
	snapSum, err := receipt.SHA256Canonical(struct {
		PRNumber int                     `json:"pr_number"`
		HeadSHA  string                  `json:"head_sha"`
		BaseSHA  string                  `json:"base_sha"`
		Records  []oath.AssignmentRecord `json:"records"`
	}{
		PRNumber: prNumber,
		HeadSHA:  pr.Head.SHA,
		BaseSHA:  pr.Base.SHA,
		Records:  records,
	})
	if err != nil {
		snapBytes, _ := json.Marshal(records)
		h := sha256.Sum256(snapBytes)
		snapSum = hex.EncodeToString(h[:])
	}

	return oath.AssignmentSnapshot{
		SnapshotID:          "gh-" + snapSum[:16],
		AuthoritativeLookup: true,
		AuthoritativeAbsent: len(records) == 0,
		Assignments:         records,
	}, nil
}

// TransitionAssignmentOptions binds PR assignment resolution to the active
// policy's project_id and protected base B's parentSpecDigest (R2-P1-3).
type TransitionAssignmentOptions struct {
	ProjectID        string
	ParentSpecDigest string
}

// FetchPullRequestAssignmentsForTransition fetches PR metadata and paginated reviews
// from GitHub REST API for a concrete (baseOID -> candOID) gate/publish transition (P1-1, R2-P1-2, R2-P1-3, R37-R42):
//   - Verifies PR is open, targets targetRef, and binds pr.Base.SHA == expectedBaseOID and pr.Head.SHA == expectedCandOID.
//   - Ignores reviews from unauthorized / drive-by accounts not present with an allowlisted human
//     reviewer role in protected base B's allowed_signers (preventing public-repo DoS, R2-P1-2).
//   - Distinguishes ordinary authorized GitHub code reviews (AuthoritativeAbsent: true with deterministic
//     review-state SnapshotID so routine approved PRs follow ordinary path R38 while ANY authorized
//     review change between gate and publish triggers R42 drift fencing) from active authorized
//     CHANGES_REQUESTED blocks (StatusReviewRequired / ReasonAssignmentPending, exit 3, R2-P1-3) and
//     explicit signed `<!-- oath-spec-assignment ... -->` reviews.
func (c *GitHubClient) FetchPullRequestAssignmentsForTransition(
	ctx context.Context,
	prNumber int,
	targetRef string,
	expectedBaseOID string,
	expectedCandOID string,
	allowedSigners []oath.SignerIdentity,
	opts TransitionAssignmentOptions,
) (oath.AssignmentSnapshot, error) {
	failClosed := oath.AssignmentSnapshot{
		AuthoritativeLookup: false,
		AuthoritativeAbsent: false,
	}
	if err := validateOwnerRepo(c.Owner, c.Repo); err != nil {
		return failClosed, err
	}
	if prNumber <= 0 {
		return failClosed, fmt.Errorf("forge/github: invalid prNumber %d", prNumber)
	}
	if err := validateProtectedRefName(targetRef); err != nil {
		return failClosed, err
	}
	if !isValidHexOID(expectedBaseOID) || !isValidHexOID(expectedCandOID) {
		return failClosed, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch, "forge/github: expectedBaseOID and expectedCandOID must be valid 40-hex commit OIDs", false, nil)
	}

	prURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prNumber)
	prCode, prData, err := c.doJSON(ctx, http.MethodGet, prURL, nil)
	if err != nil {
		return failClosed, fmt.Errorf("forge/github: fetch PR #%d: %w", prNumber, err)
	}
	if prCode != http.StatusOK {
		return failClosed, fmt.Errorf("forge/github: fetch PR #%d returned HTTP %d", prNumber, prCode)
	}
	var pr ghPRResp
	if err := rejectDuplicateJSONAndDecode(prData, &pr); err != nil {
		return failClosed, fmt.Errorf("forge/github: decode PR #%d: %w", prNumber, err)
	}
	if pr.State != "open" {
		return failClosed, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge/github: PR #%d state is %q, must be open", prNumber, pr.State),
			false,
			nil,
		)
	}
	wantBranch := branchNameFromRef(targetRef)
	if pr.Base.Ref != wantBranch {
		return failClosed, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge/github: PR #%d targets base branch %q, want %q", prNumber, pr.Base.Ref, wantBranch),
			false,
			nil,
		)
	}
	if !strings.EqualFold(pr.Base.SHA, expectedBaseOID) {
		return failClosed, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonHeadAdvanced,
			fmt.Sprintf("forge/github: PR #%d base SHA %q does not match expected base %q", prNumber, pr.Base.SHA, expectedBaseOID),
			true,
			nil,
		)
	}
	if !strings.EqualFold(pr.Head.SHA, expectedCandOID) {
		return failClosed, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonObservableInputsMismatch,
			fmt.Sprintf("forge/github: PR #%d head SHA %q does not match expected candidate %q", prNumber, pr.Head.SHA, expectedCandOID),
			true,
			nil,
		)
	}

	// Paginate through all review pages via Link: rel="next" with hard cap (P0-09).
	var reviews []ghReviewResp
	revURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews?per_page=100",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prNumber)
	for page := 1; ; page++ {
		if page > maxReviewPages {
			return failClosed, oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonInfraFault,
				fmt.Sprintf("forge/github: PR #%d reviews exceeded hard pagination cap (%d pages)", prNumber, maxReviewPages),
				false,
				nil,
			)
		}
		revCode, revHeaders, revData, err := c.doJSONWithHeaders(ctx, http.MethodGet, revURL, nil)
		if err != nil {
			return failClosed, fmt.Errorf("forge/github: fetch PR #%d reviews page %d: %w", prNumber, page, err)
		}
		if revCode != http.StatusOK {
			return failClosed, fmt.Errorf("forge/github: fetch PR #%d reviews page %d returned HTTP %d", prNumber, page, revCode)
		}
		var pageReviews []ghReviewResp
		if err := rejectDuplicateJSONAndDecode(revData, &pageReviews); err != nil {
			return failClosed, fmt.Errorf("forge/github: decode PR #%d reviews page %d: %w", prNumber, page, err)
		}
		reviews = append(reviews, pageReviews...)

		nextURL, hasNext, err := parseNextLinkURL(revHeaders.Get("Link"), c.baseURL())
		if err != nil {
			return failClosed, fmt.Errorf("forge/github: PR #%d reviews pagination: %w", prNumber, err)
		}
		if !hasNext {
			break
		}
		revURL = nextURL
	}

	now := c.nowUTC()
	signerByPrincipal := make(map[string]oath.SignerIdentity, len(allowedSigners))
	for _, s := range allowedSigners {
		if s.Revoked {
			continue
		}
		if s.ValidAfter != nil && now.Before(*s.ValidAfter) {
			continue
		}
		if s.ValidBefore != nil && !now.Before(*s.ValidBefore) {
			continue
		}
		signerByPrincipal[strings.ToLower(strings.TrimSpace(s.Principal))] = s
	}
	isAllowedReviewer := func(login string) (oath.SignerIdentity, bool) {
		s, ok := signerByPrincipal[login]
		if !ok {
			return oath.SignerIdentity{}, false
		}
		switch s.Role {
		case "maintainer", "owner", "publisher", "security":
			return s, true
		default:
			return oath.SignerIdentity{}, false
		}
	}

	latest := make(map[string]ghReviewResp)
	revCounts := make(map[string]oath.Counter)
	type reviewFingerprint struct {
		ID       int64  `json:"id"`
		Actor    string `json:"actor"`
		State    string `json:"state"`
		CommitID string `json:"commit_id"`
		BodyHash string `json:"body_hash"`
	}
	var fingerprints []reviewFingerprint
	for _, r := range reviews {
		if r.State == "COMMENTED" {
			continue
		}
		login := strings.ToLower(strings.TrimSpace(r.User.Login))
		if login == "" {
			continue
		}
		// R2-P1-2: Strictly ignore reviews from unauthorized/drive-by users not in
		// protected base B's allowed_signers human reviewer roles!
		if _, authorized := isAllowedReviewer(login); !authorized {
			continue
		}
		bh := sha256.Sum256([]byte(r.Body))
		fingerprints = append(fingerprints, reviewFingerprint{
			ID:       r.ID,
			Actor:    login,
			State:    r.State,
			CommitID: strings.ToLower(r.CommitID),
			BodyHash: hex.EncodeToString(bh[:]),
		})
		revCounts[login]++
		prev, exists := latest[login]
		if !exists || r.SubmittedAt.After(prev.SubmittedAt) || (r.SubmittedAt.Equal(prev.SubmittedAt) && r.ID > prev.ID) {
			latest[login] = r
		}
	}
	sort.Slice(fingerprints, func(i, j int) bool {
		if fingerprints[i].ID != fingerprints[j].ID {
			return fingerprints[i].ID < fingerprints[j].ID
		}
		return fingerprints[i].Actor < fingerprints[j].Actor
	})

	var logins []string
	for login := range latest {
		logins = append(logins, login)
	}
	sort.Strings(logins)

	projectID := strings.TrimSpace(opts.ProjectID)
	if projectID == "" {
		projectID = fmt.Sprintf("github.com/%s/%s", c.Owner, c.Repo)
	}
	parentSpec := strings.TrimSpace(opts.ParentSpecDigest)
	if parentSpec == "" {
		parentSpec = pr.Base.SHA
	}
	prAuthor := strings.ToLower(strings.TrimSpace(pr.User.Login))
	var records []oath.AssignmentRecord

	for _, login := range logins {
		r := latest[login]
		signer, authorized := isAllowedReviewer(login)
		if !authorized {
			continue
		}
		role := signer.Role
		// Use canonical principal from protected allowed_signers to match SSHSIG verification (R2-P2-3).
		actor := signer.Principal
		if strings.TrimSpace(actor) == "" {
			actor = r.User.Login
		}

		blk, hasSpecBlk, blkErr := parseSpecAssignmentBlock(r.Body)
		if blkErr != nil {
			return failClosed, blkErr
		}
		if hasSpecBlk {
			state := oath.AssignmentPending
			switch r.State {
			case "APPROVED":
				commitMatchesHead := r.CommitID != "" && strings.EqualFold(r.CommitID, pr.Head.SHA)
				if commitMatchesHead && login != prAuthor {
					state = oath.AssignmentApproved
				}
			case "CHANGES_REQUESTED", "DISMISSED":
				state = oath.AssignmentWithdrawn
			}
			revNum := revCounts[login]
			var pred *oath.Counter
			if revNum > 1 {
				p := revNum - 1
				pred = &p
			}
			scope := strings.TrimSpace(blk.Scope)
			if scope == "" {
				scope = targetRef
			}
			records = append(records, oath.AssignmentRecord{
				Key: oath.AssignmentKey{
					Provider:  "github",
					ProjectID: projectID,
					TargetRef: targetRef,
					ChangeID:  fmt.Sprintf("pr-%d/spec/%s", prNumber, login),
				},
				Scope:                scope,
				Revision:             revNum,
				PredecessorRevision:  pred,
				State:                state,
				Actor:                actor,
				ActorRole:            role,
				EventID:              fmt.Sprintf("gh-review-%d-%d", prNumber, r.ID),
				ParentSpecDigest:     strings.TrimSpace(blk.ParentSpecDigest),
				ProposalDigest:       strings.TrimSpace(blk.ProposalDigest),
				EffectiveSpecDigest:  strings.TrimSpace(blk.EffectiveSpecDigest),
				CanonicalDeltaDigest: strings.TrimSpace(blk.CanonicalDeltaDigest),
				RenderedRevisionHash: strings.TrimSpace(blk.RenderedRevisionHash),
				AuthorizationProof:   strings.TrimSpace(blk.AuthorizationProof),
				RecordedAt:           r.SubmittedAt,
			})
			continue
		}

		if r.State == "CHANGES_REQUESTED" {
			revNum := revCounts[login]
			var pred *oath.Counter
			if revNum > 1 {
				p := revNum - 1
				pred = &p
			}
			records = append(records, oath.AssignmentRecord{
				Key: oath.AssignmentKey{
					Provider:  "github",
					ProjectID: projectID,
					TargetRef: targetRef,
					ChangeID:  fmt.Sprintf("pr-%d/review/%s", prNumber, login),
				},
				Scope:               targetRef,
				Revision:            revNum,
				PredecessorRevision: pred,
				State:               oath.AssignmentPending,
				Actor:               actor,
				ActorRole:           role,
				EventID:             fmt.Sprintf("gh-review-%d-%d", prNumber, r.ID),
				ParentSpecDigest:    parentSpec,
				ProposalDigest:      pr.Head.SHA,
				RecordedAt:          r.SubmittedAt,
			})
		}
	}

	snapSum, err := receipt.SHA256Canonical(struct {
		PRNumber     int                     `json:"pr_number"`
		HeadSHA      string                  `json:"head_sha"`
		BaseSHA      string                  `json:"base_sha"`
		Fingerprints []reviewFingerprint     `json:"fingerprints"`
		Records      []oath.AssignmentRecord `json:"records"`
	}{
		PRNumber:     prNumber,
		HeadSHA:      strings.ToLower(pr.Head.SHA),
		BaseSHA:      strings.ToLower(pr.Base.SHA),
		Fingerprints: fingerprints,
		Records:      records,
	})
	if err != nil {
		return failClosed, fmt.Errorf("forge/github: hash transition snapshot: %w", err)
	}

	return oath.AssignmentSnapshot{
		SnapshotID:          "gh-pr-" + snapSum[:16],
		AuthoritativeLookup: true,
		AuthoritativeAbsent: len(records) == 0,
		Assignments:         records,
	}, nil
}

type ghGraphQLRequest struct {
	Query     string         `json:"query"`
	Variables map[string]any `json:"variables,omitempty"`
}

type ghGraphQLError struct {
	Message string `json:"message"`
}

type ghUpdateRefsResp struct {
	Data struct {
		UpdateRefs *struct {
			ClientMutationID string `json:"clientMutationId"`
			RefUpdates       []struct {
				Name   string `json:"name"`
				Target struct {
					OID string `json:"oid"`
				} `json:"target"`
			} `json:"refUpdates"`
		} `json:"updateRefs"`
	} `json:"data"`
	Errors []ghGraphQLError `json:"errors"`
}

const updateRefsMutation = `mutation OathUpdateRefs($input: UpdateRefsInput!) {
  updateRefs(input: $input) {
    clientMutationId
    refUpdates {
      name
      target { oid }
    }
  }
}`

// PublishUpdateRefs executes GitHub's GraphQL updateRefs mutation checking
// expected beforeOid atomically for targetRef and optional protected ledgerRef.
// Fails closed on GraphQL errors or returned OID mismatches.
func (c *GitHubClient) PublishUpdateRefs(ctx context.Context, req UpdateRefsRequest) (*UpdateRefsResult, error) {
	if err := validateOwnerRepo(c.Owner, c.Repo); err != nil {
		return nil, err
	}
	if err := validateProtectedRefName(req.TargetRef); err != nil {
		return nil, err
	}
	if !isValidHexOID(req.BaseOID) || !isValidHexOID(req.CandOID) {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"forge/github: invalid baseOID or candOID",
			false,
			nil,
		)
	}
	if isZeroOID(req.CandOID) {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"forge/github: all-zeros candOID is forbidden (would delete protected ref)",
			false,
			nil,
		)
	}
	if strings.EqualFold(req.BaseOID, req.CandOID) {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"forge/github: baseOID and candOID must differ",
			false,
			nil,
		)
	}

	refUpdates := []map[string]any{
		{
			"name":      req.TargetRef,
			"beforeOid": strings.ToLower(req.BaseOID),
			"afterOid":  strings.ToLower(req.CandOID),
			"force":     false,
		},
	}

	wantLedger := req.LedgerRef != ""
	if wantLedger {
		if !strings.HasPrefix(req.LedgerRef, "refs/heads/") {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("ledger ref %q must be under refs/heads/* (§2)", req.LedgerRef),
				false,
				nil,
			)
		}
		if err := validateProtectedRefName(req.LedgerRef); err != nil {
			return nil, err
		}
		if req.LedgerRef == req.TargetRef {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"ledger ref must differ from target ref",
				false,
				nil,
			)
		}
		if !isValidHexOID(req.LedgerPrevOID) || !isValidHexOID(req.LedgerNextOID) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"forge/github: invalid ledgerPrevOID or ledgerNextOID",
				false,
				nil,
			)
		}
		if isZeroOID(req.LedgerNextOID) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"forge/github: all-zeros ledgerNextOID is forbidden (would delete protected ledger ref)",
				false,
				nil,
			)
		}
		if strings.EqualFold(req.LedgerPrevOID, req.LedgerNextOID) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				"forge/github: ledgerPrevOID and ledgerNextOID must differ",
				false,
				nil,
			)
		}
		refUpdates = append(refUpdates, map[string]any{
			"name":      req.LedgerRef,
			"beforeOid": strings.ToLower(req.LedgerPrevOID),
			"afterOid":  strings.ToLower(req.LedgerNextOID),
			"force":     false,
		})
	}

	repoNodeID := req.RepositoryNodeID
	if repoNodeID == "" {
		repoURL := fmt.Sprintf("%s/repos/%s/%s", c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo))
		code, data, err := c.doJSON(ctx, http.MethodGet, repoURL, nil)
		if err != nil {
			return nil, fmt.Errorf("forge/github: resolve repositoryId: %w", err)
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("forge/github: resolve repositoryId returned HTTP %d", code)
		}
		var repo ghRepoResp
		if err := rejectDuplicateJSONAndDecode(data, &repo); err != nil {
			return nil, fmt.Errorf("forge/github: decode repositoryId: %w", err)
		}
		if repo.NodeID == "" {
			return nil, fmt.Errorf("forge/github: repository node_id is empty")
		}
		repoNodeID = repo.NodeID
	}

	mutID := req.ClientMutationID
	if mutID == "" {
		mutID = "oath-" + strings.ToLower(req.CandOID[:12])
	}

	gqlReq := ghGraphQLRequest{
		Query: updateRefsMutation,
		Variables: map[string]any{
			"input": map[string]any{
				"repositoryId":     repoNodeID,
				"clientMutationId": mutID,
				"refUpdates":       refUpdates,
			},
		},
	}

	code, data, err := c.doJSON(ctx, http.MethodPost, c.graphqlURL(), gqlReq)
	if err != nil {
		return nil, fmt.Errorf("forge/github: updateRefs request: %w", err)
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("forge/github: updateRefs returned HTTP %d", code)
	}
	var resp ghUpdateRefsResp
	if err := rejectDuplicateJSONAndDecode(data, &resp); err != nil {
		return nil, fmt.Errorf("forge/github: decode updateRefs response: %w", err)
	}
	if len(resp.Errors) > 0 {
		msgs := make([]string, 0, len(resp.Errors))
		isStaleCAS := false
		isAuthOrPerm := false
		for _, e := range resp.Errors {
			msgs = append(msgs, e.Message)
			low := strings.ToLower(e.Message)
			switch {
			case strings.Contains(low, "forbidden"), strings.Contains(low, "unauthorized"), strings.Contains(low, "permission"), strings.Contains(low, "protected branch"), strings.Contains(low, "not authorized"), strings.Contains(low, "bad credentials"):
				isAuthOrPerm = true
			case strings.Contains(low, "expected"), strings.Contains(low, "beforeoid"), strings.Contains(low, "stale"), strings.Contains(low, "fast-forward"), strings.Contains(low, "non-fast-forward"), strings.Contains(low, "conflict"), strings.Contains(low, "already exists"), strings.Contains(low, "out of date"):
				isStaleCAS = true
			}
		}
		joined := strings.Join(msgs, "; ")
		if isAuthOrPerm {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonWriterNotQualified,
				fmt.Sprintf("github updateRefs authorization/policy error: %s", joined),
				false,
				nil,
			)
		}
		if isStaleCAS {
			return nil, oath.NewGateError(
				oath.StatusStale,
				oath.ReasonHeadAdvanced,
				fmt.Sprintf("github updateRefs CAS/stale error: %s", joined),
				true,
				nil,
			)
		}
		return nil, oath.NewGateError(
			oath.StatusInconclusive,
			oath.ReasonInfraFault,
			fmt.Sprintf("github updateRefs GraphQL error: %s", joined),
			false,
			nil,
		)
	}
	if resp.Data.UpdateRefs == nil {
		return nil, fmt.Errorf("forge/github: updateRefs response missing data.updateRefs")
	}

	observed := make(map[string]string, len(resp.Data.UpdateRefs.RefUpdates))
	for _, ru := range resp.Data.UpdateRefs.RefUpdates {
		observed[ru.Name] = strings.ToLower(ru.Target.OID)
	}

	wantCand := strings.ToLower(req.CandOID)
	gotCand, ok := observed[req.TargetRef]
	if !ok || gotCand != wantCand {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("github updateRefs target %s returned OID %q, want %q", req.TargetRef, gotCand, wantCand),
			false,
			nil,
		)
	}

	res := &UpdateRefsResult{
		TargetRef:     req.TargetRef,
		LandedOID:     gotCand,
		MutationID:    resp.Data.UpdateRefs.ClientMutationID,
		VerifiedExact: true,
	}

	if wantLedger {
		wantLedgerOID := strings.ToLower(req.LedgerNextOID)
		gotLedger, ok := observed[req.LedgerRef]
		if !ok || gotLedger != wantLedgerOID {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("github updateRefs ledger %s returned OID %q, want %q", req.LedgerRef, gotLedger, wantLedgerOID),
				false,
				nil,
			)
		}
		res.LedgerRef = req.LedgerRef
		res.LedgerLanded = gotLedger
	}

	return res, nil
}
