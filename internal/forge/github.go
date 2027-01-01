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

func decodeJSONStrict(data []byte, dst any) error {
	return json.Unmarshal(data, dst)
}

// GitHubClient provides pure-Go stdlib REST and GraphQL operations for GitHub
// capability probing, protected PR assignment resolution, and B2 atomic updateRefs.
type GitHubClient struct {
	BaseURL    string // e.g. "https://api.github.com" or httptest.Server URL
	GraphQLURL string // optional override; defaults to "<BaseURL>/graphql"
	Token      string
	Owner      string
	Repo       string
	HTTPClient *http.Client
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
	Type string `json:"type"`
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
}

// ProbeRepoCapabilities queries GitHub repo metadata, branch protection, and
// rulesets, distinguishing personal User repos (no Merge Queue -> B1) from
// Organization repos with verified enforcement controls (docs/SPEC.md §6, R49).
func (c *GitHubClient) ProbeRepoCapabilities(ctx context.Context, targetRef string) (*RepoCapabilityReport, error) {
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

	// Inspect classic branch protection.
	protURL := fmt.Sprintf("%s/repos/%s/%s/branches/%s/protection",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), url.PathEscape(branch))
	protCode, protData, protErr := c.doJSON(ctx, http.MethodGet, protURL, nil)
	if protErr == nil && protCode == http.StatusOK {
		var prot ghBranchProtection
		if decErr := rejectDuplicateJSONAndDecode(protData, &prot); decErr == nil {
			report.BranchProtected = true
			if prot.EnforceAdmins == nil || !prot.EnforceAdmins.Enabled {
				report.CompetingWritePaths = append(report.CompetingWritePaths, "admin_bypass_enabled")
			}
			if prot.AllowForcePushes != nil && prot.AllowForcePushes.Enabled {
				report.CompetingWritePaths = append(report.CompetingWritePaths, "force_push_allowed")
			}
			if prot.AllowDeletions != nil && prot.AllowDeletions.Enabled {
				report.CompetingWritePaths = append(report.CompetingWritePaths, "branch_deletion_allowed")
			}
		}
	}

	// Inspect repository rulesets covering target branch.
	rulesURL := fmt.Sprintf("%s/repos/%s/%s/rules/branches/%s",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), url.PathEscape(branch))
	rulesCode, rulesData, rulesErr := c.doJSON(ctx, http.MethodGet, rulesURL, nil)
	hasNonFF := false
	hasDeletionRule := false
	if rulesErr == nil && rulesCode == http.StatusOK {
		var rules []ghBranchRule
		if decErr := rejectDuplicateJSONAndDecode(rulesData, &rules); decErr == nil {
			for _, r := range rules {
				switch r.Type {
				case "merge_queue":
					report.HasMergeQueue = true
				case "non_fast_forward":
					hasNonFF = true
				case "deletion":
					hasDeletionRule = true
				case "pull_request":
					report.BranchProtected = true
				}
			}
		}
	}
	if !report.BranchProtected {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "no_branch_protection")
		report.Blockers = append(report.Blockers, "branch_protection_missing")
	}
	if !hasNonFF && !report.BranchProtected {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "non_fast_forward_unblocked")
	}
	if !hasDeletionRule && !report.BranchProtected {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "deletion_unblocked")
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
		if len(report.CompetingWritePaths) == 0 && report.HasMergeQueue && report.BranchProtected {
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
	CommitID    string    `json:"commit_id"`
	SubmittedAt time.Time `json:"submitted_at"`
	User        struct {
		Login string `json:"login"`
	} `json:"user"`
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

	revURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews?per_page=100",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prNumber)
	revCode, revData, err := c.doJSON(ctx, http.MethodGet, revURL, nil)
	if err != nil {
		return failClosed, fmt.Errorf("forge/github: fetch PR #%d reviews: %w", prNumber, err)
	}
	if revCode != http.StatusOK {
		return failClosed, fmt.Errorf("forge/github: fetch PR #%d reviews returned HTTP %d", prNumber, revCode)
	}
	var reviews []ghReviewResp
	if err := rejectDuplicateJSONAndDecode(revData, &reviews); err != nil {
		return failClosed, fmt.Errorf("forge/github: decode PR #%d reviews: %w", prNumber, err)
	}

	// Build allowlist map from non-revoked allowedSigners.
	signerByPrincipal := make(map[string]oath.SignerIdentity, len(allowedSigners))
	for _, s := range allowedSigners {
		if s.Revoked {
			continue
		}
		signerByPrincipal[strings.ToLower(strings.TrimSpace(s.Principal))] = s
	}

	// Keep the latest review per reviewer (GitHub orders chronologically; compare SubmittedAt & ID).
	latest := make(map[string]ghReviewResp)
	for _, r := range reviews {
		if r.State == "COMMENTED" {
			continue
		}
		login := strings.ToLower(strings.TrimSpace(r.User.Login))
		if login == "" {
			continue
		}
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
	key := oath.AssignmentKey{
		Provider:  "github",
		ProjectID: projectID,
		TargetRef: targetRef,
		ChangeID:  fmt.Sprintf("pr-%d", prNumber),
	}

	var records []oath.AssignmentRecord
	prAuthor := strings.ToLower(strings.TrimSpace(pr.User.Login))
	revNum := oath.Counter(1)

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
			// Never allow self-approval or unauthorized reviewer to produce AssignmentApproved.
			if authorized && login != prAuthor && (role == "maintainer" || role == "owner" || role == "publisher" || role == "security") {
				state = oath.AssignmentApproved
			}
		case "CHANGES_REQUESTED", "DISMISSED":
			state = oath.AssignmentWithdrawn
		}

		var pred *oath.Counter
		if revNum > 1 {
			p := revNum - 1
			pred = &p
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
		revNum++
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
	if err := validateProtectedRefName(req.TargetRef); err != nil {
		return nil, err
	}
	if !isValidHexOID(req.BaseOID) || !isValidHexOID(req.CandOID) {
		return nil, fmt.Errorf("forge/github: invalid baseOID or candOID")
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
			return nil, fmt.Errorf("forge/github: invalid ledgerPrevOID or ledgerNextOID")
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
		for _, e := range resp.Errors {
			msgs = append(msgs, e.Message)
		}
		return nil, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonHeadAdvanced,
			fmt.Sprintf("github updateRefs GraphQL error: %s", strings.Join(msgs, "; ")),
			true,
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
