package forge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Code000-211/oath/pkg/oath"
)

// ForgejoClient provides pure-Go stdlib Forgejo v17 capability probing and
// exact-SHA fast-forward-only PR merge operations (docs/SPEC.md §6, R49-R51).
type ForgejoClient struct {
	BaseURL           string // e.g. "https://codeberg.org" or httptest.Server URL
	Token             string
	Owner             string
	Repo              string
	PublisherUsername string // optional designated publisher username for whitelist verification
	HTTPClient        *http.Client
}

func (c *ForgejoClient) baseURL() string {
	return strings.TrimRight(c.BaseURL, "/")
}

func (c *ForgejoClient) doJSON(ctx context.Context, method, fullURL string, reqBody any) (int, []byte, error) {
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
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "oath-forge/1")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "token "+c.Token)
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

type forgejoBranchProtection struct {
	BranchName                  string   `json:"branch_name"`
	RuleName                    string   `json:"rule_name"`
	EnablePush                  bool     `json:"enable_push"`
	EnablePushWhitelist         bool     `json:"enable_push_whitelist"`
	EnableForcePush             bool     `json:"enable_force_push"`
	EnableForcePushAllowlist    bool     `json:"enable_force_push_allowlist"`
	ForcePushAllowlistUsernames []string `json:"force_push_allowlist_usernames"`
	ForcePushAllowlistTeams     []string `json:"force_push_allowlist_teams"`
	EnableMergeWhitelist        bool     `json:"enable_merge_whitelist"`
	BlockOnOutdatedBranch       bool     `json:"block_on_outdated_branch"`
	BlockOnRejectedReviews      bool     `json:"block_on_rejected_reviews"`
	DismissStaleApprovals       bool     `json:"dismiss_stale_approvals"`
	RequiredApprovals           int      `json:"required_approvals"`
	PushWhitelistUsers          []string `json:"push_whitelist_usernames"`
	PushWhitelistTeams          []string `json:"push_whitelist_teams"`
	MergeWhitelistUsers         []string `json:"merge_whitelist_usernames"`
	MergeWhitelistTeams         []string `json:"merge_whitelist_teams"`
}

func isStrictPublisherList(users, teams []string, publisher string) bool {
	pub := strings.ToLower(strings.TrimSpace(publisher))
	if pub == "" || len(teams) > 0 || len(users) != 1 {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(users[0]), pub)
}

// ProbeCapabilities inspects Forgejo v17 branch protection rules for targetRef
// and reports competing push paths and whether fast-forward-only B2 enforcement
// is viable (docs/SPEC.md §6, R49).
func (c *ForgejoClient) ProbeCapabilities(ctx context.Context, targetRef string) (*RepoCapabilityReport, error) {
	if err := validateOwnerRepo(c.Owner, c.Repo); err != nil {
		return nil, err
	}
	if err := validateProtectedRefName(targetRef); err != nil {
		return nil, err
	}
	branch := branchNameFromRef(targetRef)
	report := &RepoCapabilityReport{
		Forge:                "forgejo",
		Owner:                c.Owner,
		Repo:                 c.Repo,
		TargetRef:            targetRef,
		FastForwardOnlyMerge: true,
		RecommendedMode:      oath.ModeObserve,
	}

	protURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/branch_protections/%s",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), url.PathEscape(branch))
	code, data, err := c.doJSON(ctx, http.MethodGet, protURL, nil)
	if err != nil {
		return nil, fmt.Errorf("forge/forgejo: get branch protection: %w", err)
	}
	if code == http.StatusNotFound {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "no_branch_protection")
		report.Blockers = append(report.Blockers, "branch_protection_missing")
		return report, nil
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("forge/forgejo: get branch protection returned HTTP %d", code)
	}
	var bp forgejoBranchProtection
	if err := rejectDuplicateJSONAndDecode(data, &bp); err != nil {
		return nil, fmt.Errorf("forge/forgejo: decode branch protection: %w", err)
	}

	report.BranchProtected = true
	report.BlockOutdatedBranch = bp.BlockOnOutdatedBranch
	report.MergeWhitelist = bp.EnableMergeWhitelist

	if !bp.BlockOnOutdatedBranch {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "outdated_branch_merge_allowed")
		report.Blockers = append(report.Blockers, "block_on_outdated_branch_disabled")
	}
	if !bp.BlockOnRejectedReviews {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "rejected_reviews_not_blocking")
		report.Blockers = append(report.Blockers, "block_on_rejected_reviews_disabled")
	}
	if !bp.DismissStaleApprovals {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "stale_approvals_not_dismissed")
		report.Blockers = append(report.Blockers, "dismiss_stale_approvals_disabled")
	}
	if !bp.EnableMergeWhitelist {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "unrestricted_merge_path")
		report.Blockers = append(report.Blockers, "merge_whitelist_disabled")
	} else if !isStrictPublisherList(bp.MergeWhitelistUsers, bp.MergeWhitelistTeams, c.PublisherUsername) {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "merge_whitelist_not_publisher_only")
		report.Blockers = append(report.Blockers, "merge_whitelist_not_publisher_only")
	}
	if bp.EnablePush {
		if !bp.EnablePushWhitelist || !isStrictPublisherList(bp.PushWhitelistUsers, bp.PushWhitelistTeams, c.PublisherUsername) {
			report.CompetingWritePaths = append(report.CompetingWritePaths, "direct_push_not_publisher_only")
			report.Blockers = append(report.Blockers, "direct_push_enabled")
		}
	}
	if bp.EnableForcePush || (bp.EnableForcePushAllowlist && (len(bp.ForcePushAllowlistUsernames) > 0 || len(bp.ForcePushAllowlistTeams) > 0)) {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "force_push_allowed")
		report.Blockers = append(report.Blockers, "force_push_enabled")
	}

	sort.Strings(report.CompetingWritePaths)
	sort.Strings(report.Blockers)

	if len(report.CompetingWritePaths) == 0 && len(report.Blockers) == 0 && bp.BlockOnOutdatedBranch && bp.EnableMergeWhitelist {
		report.RecommendedMode = oath.ModeEnforced
	}
	return report, nil
}

type forgejoMergeReq struct {
	Do           string `json:"Do"`
	HeadCommitID string `json:"head_commit_id"`
}

type forgejoPRResp struct {
	Number         int    `json:"number"`
	State          string `json:"state"`
	Merged         bool   `json:"merged"`
	MergeCommitSHA string `json:"merge_commit_sha"`
	Base           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"base"`
	Head struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
}

type forgejoPRCommitResp struct {
	SHA     string `json:"sha"`
	Parents []struct {
		SHA string `json:"sha"`
	} `json:"parents"`
}

type forgejoBranchResp struct {
	Name   string `json:"name"`
	Commit struct {
		ID string `json:"id"`
	} `json:"commit"`
}

// MergeFastForwardOnly verifies expectedBaseOID and single-commit sole-parent B -> C
// via PR metadata/commits pre-merge, executes Forgejo's fast-forward-only PR merge
// with head_commit_id: expectedHeadOID, then verifies both merged PR SHA and live
// base branch tip match expectedHeadOID without SHA rewrite.
func (c *ForgejoClient) MergeFastForwardOnly(ctx context.Context, prIndex int, expectedBaseOID, expectedHeadOID string) (*MergeResult, error) {
	if err := validateOwnerRepo(c.Owner, c.Repo); err != nil {
		return nil, err
	}
	if prIndex <= 0 {
		return nil, fmt.Errorf("forge/forgejo: invalid prIndex %d", prIndex)
	}
	if !isValidHexOID(expectedBaseOID) || !isValidHexOID(expectedHeadOID) {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge/forgejo: invalid expectedBaseOID %q or expectedHeadOID %q", expectedBaseOID, expectedHeadOID),
			false,
			nil,
		)
	}
	if isZeroOID(expectedHeadOID) || strings.EqualFold(expectedBaseOID, expectedHeadOID) {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			"forge/forgejo: expectedHeadOID must be non-zero and differ from expectedBaseOID",
			false,
			nil,
		)
	}
	wantBase := strings.ToLower(expectedBaseOID)
	wantHead := strings.ToLower(expectedHeadOID)

	prURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/pulls/%d",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prIndex)

	// Pre-merge metadata verification: PR must be open, unmerged, base == B, head == C.
	preCode, preData, err := c.doJSON(ctx, http.MethodGet, prURL, nil)
	if err != nil {
		return nil, fmt.Errorf("forge/forgejo: pre-merge fetch PR #%d: %w", prIndex, err)
	}
	if preCode != http.StatusOK {
		return nil, fmt.Errorf("forge/forgejo: pre-merge fetch PR #%d returned HTTP %d", prIndex, preCode)
	}
	var prePR forgejoPRResp
	if err := rejectDuplicateJSONAndDecode(preData, &prePR); err != nil {
		return nil, fmt.Errorf("forge/forgejo: decode pre-merge PR #%d: %w", prIndex, err)
	}
	if prePR.Merged || (prePR.State != "" && prePR.State != "open") {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge/forgejo: PR #%d is not open/unmerged (state=%q merged=%v)", prIndex, prePR.State, prePR.Merged),
			false,
			nil,
		)
	}
	if !strings.EqualFold(prePR.Base.SHA, wantBase) {
		return nil, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonHeadAdvanced,
			fmt.Sprintf("forge/forgejo: PR #%d base SHA %q != expected %q", prIndex, prePR.Base.SHA, wantBase),
			true,
			nil,
		)
	}
	if !strings.EqualFold(prePR.Head.SHA, wantHead) {
		return nil, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonHeadAdvanced,
			fmt.Sprintf("forge/forgejo: PR #%d head SHA %q != expected %q", prIndex, prePR.Head.SHA, wantHead),
			true,
			nil,
		)
	}

	// Pre-merge single-commit sole-parent B -> C verification (§6).
	commitsURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/pulls/%d/commits",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prIndex)
	cCode, cData, err := c.doJSON(ctx, http.MethodGet, commitsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("forge/forgejo: fetch PR #%d commits: %w", prIndex, err)
	}
	if cCode != http.StatusOK {
		return nil, fmt.Errorf("forge/forgejo: fetch PR #%d commits returned HTTP %d", prIndex, cCode)
	}
	var commits []forgejoPRCommitResp
	if err := rejectDuplicateJSONAndDecode(cData, &commits); err != nil {
		return nil, fmt.Errorf("forge/forgejo: decode PR #%d commits: %w", prIndex, err)
	}
	if len(commits) != 1 ||
		!strings.EqualFold(commits[0].SHA, wantHead) ||
		len(commits[0].Parents) != 1 ||
		!strings.EqualFold(commits[0].Parents[0].SHA, wantBase) {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge/forgejo: PR #%d must contain exactly one commit %s with sole parent %s (got %d commits)", prIndex, wantHead, wantBase, len(commits)),
			false,
			nil,
		)
	}

	mergeURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/pulls/%d/merge",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prIndex)
	code, data, err := c.doJSON(ctx, http.MethodPost, mergeURL, forgejoMergeReq{
		Do:           "fast-forward-only",
		HeadCommitID: wantHead,
	})
	if err != nil {
		return nil, fmt.Errorf("forge/forgejo: merge PR #%d: %w", prIndex, err)
	}
	if code == http.StatusConflict || code == http.StatusMethodNotAllowed {
		return nil, oath.NewGateError(
			oath.StatusStale,
			oath.ReasonHeadAdvanced,
			fmt.Sprintf("forgejo fast-forward-only merge PR #%d rejected (HTTP %d): %s", prIndex, code, strings.TrimSpace(string(data))),
			true,
			nil,
		)
	}
	if code != http.StatusOK && code != http.StatusNoContent {
		return nil, fmt.Errorf("forge/forgejo: merge PR #%d returned HTTP %d: %s", prIndex, code, strings.TrimSpace(string(data)))
	}

	// Post-merge verification: PR merged_commit_sha AND base branch tip must equal wantHead.
	prCode, prData, err := c.doJSON(ctx, http.MethodGet, prURL, nil)
	if err != nil {
		return nil, fmt.Errorf("forge/forgejo: verify merged PR #%d: %w", prIndex, err)
	}
	if prCode != http.StatusOK {
		return nil, fmt.Errorf("forge/forgejo: verify merged PR #%d returned HTTP %d", prIndex, prCode)
	}
	var pr forgejoPRResp
	if err := rejectDuplicateJSONAndDecode(prData, &pr); err != nil {
		return nil, fmt.Errorf("forge/forgejo: decode merged PR #%d: %w", prIndex, err)
	}
	gotSHA := strings.ToLower(pr.MergeCommitSHA)
	if !pr.Merged || gotSHA != wantHead {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("forgejo PR #%d merge_commit_sha=%q (merged=%v), want exact %q", prIndex, gotSHA, pr.Merged, wantHead),
			false,
			nil,
		)
	}

	if prePR.Base.Ref != "" {
		branchURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/branches/%s",
			c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), url.PathEscape(prePR.Base.Ref))
		bCode, bData, err := c.doJSON(ctx, http.MethodGet, branchURL, nil)
		if err != nil {
			return nil, fmt.Errorf("forge/forgejo: verify post-merge branch %q tip: %w", prePR.Base.Ref, err)
		}
		if bCode != http.StatusOK {
			return nil, fmt.Errorf("forge/forgejo: verify post-merge branch %q returned HTTP %d", prePR.Base.Ref, bCode)
		}
		var br forgejoBranchResp
		if err := rejectDuplicateJSONAndDecode(bData, &br); err != nil {
			return nil, fmt.Errorf("forge/forgejo: decode post-merge branch %q: %w", prePR.Base.Ref, err)
		}
		if !strings.EqualFold(br.Commit.ID, wantHead) {
			return nil, oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("forgejo post-merge branch %q tip=%q, want exact %q", prePR.Base.Ref, br.Commit.ID, wantHead),
				false,
				nil,
			)
		}
	}

	return &MergeResult{
		PRIndex:         prIndex,
		Merged:          true,
		ExpectedHeadOID: wantHead,
		MergeCommitSHA:  gotSHA,
		VerifiedExact:   true,
	}, nil
}
