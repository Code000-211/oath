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
	BaseURL    string // e.g. "https://codeberg.org" or httptest.Server URL
	Token      string
	Owner      string
	Repo       string
	HTTPClient *http.Client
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
	BranchName            string   `json:"branch_name"`
	RuleName              string   `json:"rule_name"`
	EnablePush            bool     `json:"enable_push"`
	EnablePushWhitelist   bool     `json:"enable_push_whitelist"`
	EnableForcePush       bool     `json:"enable_force_push"`
	EnableMergeWhitelist  bool     `json:"enable_merge_whitelist"`
	BlockOnOutdatedBranch bool     `json:"block_on_outdated_branch"`
	RequiredApprovals     int      `json:"required_approvals"`
	PushWhitelistUsers    []string `json:"push_whitelist_usernames"`
	MergeWhitelistUsers   []string `json:"merge_whitelist_usernames"`
}

// ProbeCapabilities inspects Forgejo v17 branch protection rules for targetRef
// and reports competing push paths and whether fast-forward-only B2 enforcement
// is viable (docs/SPEC.md §6, R49).
func (c *ForgejoClient) ProbeCapabilities(ctx context.Context, targetRef string) (*RepoCapabilityReport, error) {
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
	if !bp.EnableMergeWhitelist {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "unrestricted_merge_path")
		report.Blockers = append(report.Blockers, "merge_whitelist_disabled")
	}
	if bp.EnablePush && !bp.EnablePushWhitelist {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "unrestricted_direct_push")
		report.Blockers = append(report.Blockers, "direct_push_enabled")
	}
	if bp.EnableForcePush {
		report.CompetingWritePaths = append(report.CompetingWritePaths, "force_push_allowed")
		report.Blockers = append(report.Blockers, "force_push_enabled")
	}

	sort.Strings(report.CompetingWritePaths)
	sort.Strings(report.Blockers)

	if len(report.CompetingWritePaths) == 0 && bp.BlockOnOutdatedBranch && bp.EnableMergeWhitelist {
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
	Merged         bool   `json:"merged"`
	MergeCommitSHA string `json:"merge_commit_sha"`
}

// MergeFastForwardOnly calls Forgejo's PR merge endpoint with Do: "fast-forward-only"
// and head_commit_id: expectedHeadOID, then verifies exact candOID landed without SHA rewrite.
func (c *ForgejoClient) MergeFastForwardOnly(ctx context.Context, prIndex int, expectedHeadOID string) (*MergeResult, error) {
	if prIndex <= 0 {
		return nil, fmt.Errorf("forge/forgejo: invalid prIndex %d", prIndex)
	}
	if !isValidHexOID(expectedHeadOID) {
		return nil, fmt.Errorf("forge/forgejo: invalid expectedHeadOID %q", expectedHeadOID)
	}
	wantOID := strings.ToLower(expectedHeadOID)

	mergeURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/pulls/%d/merge",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prIndex)
	code, data, err := c.doJSON(ctx, http.MethodPost, mergeURL, forgejoMergeReq{
		Do:           "fast-forward-only",
		HeadCommitID: wantOID,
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

	// Verify exact landed commit SHA without trusting 200/204 alone.
	prURL := fmt.Sprintf("%s/api/v1/repos/%s/%s/pulls/%d",
		c.baseURL(), url.PathEscape(c.Owner), url.PathEscape(c.Repo), prIndex)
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
	if !pr.Merged || gotSHA != wantOID {
		return nil, oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("forgejo PR #%d merge_commit_sha=%q (merged=%v), want exact %q", prIndex, gotSHA, pr.Merged, wantOID),
			false,
			nil,
		)
	}

	return &MergeResult{
		PRIndex:         prIndex,
		Merged:          true,
		ExpectedHeadOID: wantOID,
		MergeCommitSHA:  gotSHA,
		VerifiedExact:   true,
	}, nil
}
