// Package forge implements pure-Go stdlib forge capability probes, protected
// PR assignment lookups, and B2 exact-C atomic publishers (docs/SPEC.md §6, R49-R51).
package forge

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	defaultHTTPTimeout    = 30 * time.Second
	maxAPIResponseBytes   = 8 * 1024 * 1024 // 8 MiB hard cap on forge API responses
	defaultGitHubAPIURL   = "https://api.github.com"
	defaultLedgerRefName  = "refs/heads/_oath/ledger"
)

// RepoCapabilityReport captures real forge enforcement capability probe output (§6, R49).
type RepoCapabilityReport struct {
	Forge                string              `json:"forge"` // "github" | "forgejo"
	Owner                string              `json:"owner"`
	Repo                 string              `json:"repo"`
	OwnerType            string              `json:"owner_type,omitempty"` // "User" | "Organization"
	TargetRef            string              `json:"target_ref"`
	HasMergeQueue        bool                `json:"has_merge_queue"`
	FastForwardOnlyMerge bool                `json:"fast_forward_only_merge"`
	BranchProtected      bool                `json:"branch_protected"`
	BlockOutdatedBranch  bool                `json:"block_on_outdated_branch"`
	MergeWhitelist       bool                `json:"merge_whitelist"`
	CompetingWritePaths  []string            `json:"competing_write_paths,omitempty"`
	RecommendedMode      oath.DeploymentMode `json:"recommended_mode"`
	Blockers             []string            `json:"blockers,omitempty"`
}

// UpdateRefsRequest configures an atomic GitHub GraphQL updateRefs transition.
type UpdateRefsRequest struct {
	RepositoryNodeID string
	TargetRef        string
	BaseOID          string
	CandOID          string
	LedgerRef        string // optional; must be under refs/heads/ per §2 Hosted Forge Ref Protection Rule
	LedgerPrevOID    string
	LedgerNextOID    string
	ClientMutationID string
}

// UpdateRefsResult captures verified ref OIDs returned by updateRefs.
type UpdateRefsResult struct {
	TargetRef     string `json:"target_ref"`
	LandedOID     string `json:"landed_oid"`
	LedgerRef     string `json:"ledger_ref,omitempty"`
	LedgerLanded  string `json:"ledger_landed_oid,omitempty"`
	MutationID    string `json:"mutation_id,omitempty"`
	VerifiedExact bool   `json:"verified_exact"`
}

// MergeResult captures verified fast-forward-only PR merge output from Forgejo.
type MergeResult struct {
	PRIndex         int    `json:"pr_index"`
	Merged          bool   `json:"merged"`
	ExpectedHeadOID string `json:"expected_head_oid"`
	MergeCommitSHA  string `json:"merge_commit_sha"`
	VerifiedExact   bool   `json:"verified_exact"`
}

func isValidHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isZeroOID(s string) bool {
	if !isValidHexOID(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

var validOwnerRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func validateOwnerRepo(owner, repo string) error {
	for _, pair := range []struct {
		label string
		val   string
	}{
		{"owner", owner},
		{"repo", repo},
	} {
		if pair.val == "" || pair.val == "." || pair.val == ".." || !validOwnerRepoRe.MatchString(pair.val) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("forge: invalid %s path segment %q", pair.label, pair.val),
				false,
				nil,
			)
		}
	}
	return nil
}

func validateProtectedRefName(ref string) error {
	if ref == "" || strings.HasPrefix(ref, "-") {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge: invalid ref name %q", ref),
			false,
			nil,
		)
	}
	if !strings.HasPrefix(ref, "refs/heads/") && !strings.HasPrefix(ref, "refs/tags/") {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("hosted forge ref %q must be under refs/heads/* or refs/tags/* (§2)", ref),
			false,
			nil,
		)
	}
	if !gitplumb.IsValidGitRefName(ref) {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonPolicyViolation,
			fmt.Sprintf("forge: ref name %q violates git check-ref-format rules", ref),
			false,
			nil,
		)
	}
	return nil
}

func branchNameFromRef(ref string) string {
	return strings.TrimPrefix(ref, "refs/heads/")
}

func readBoundedBody(r io.Reader) ([]byte, error) {
	limited := io.LimitReader(r, maxAPIResponseBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(data) > maxAPIResponseBytes {
		return nil, fmt.Errorf("forge: API response exceeded %d byte safety cap", maxAPIResponseBytes)
	}
	return data, nil
}

func rejectDuplicateJSONAndDecode(data []byte, dst any) error {
	return receipt.DecodeExternalJSON(data, dst)
}

func defaultHTTPClient(c *http.Client) *http.Client {
	if c != nil {
		clone := *c
		if clone.Timeout == 0 {
			clone.Timeout = defaultHTTPTimeout
		}
		if clone.CheckRedirect == nil {
			clone.CheckRedirect = func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return fmt.Errorf("forge: too many redirects")
				}
				if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
					req.Header.Del("Authorization")
				}
				return nil
			}
		}
		return &clone
	}
	return &http.Client{
		Timeout: defaultHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("forge: too many redirects")
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}
