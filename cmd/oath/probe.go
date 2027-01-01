package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Code000-211/oath/internal/forge"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/publish"
	"github.com/Code000-211/oath/pkg/oath"
)

type probeSummary struct {
	Scope                 string              `json:"scope"`
	Mode                  oath.DeploymentMode `json:"mode"`
	Status                oath.GateStatus     `json:"status"`
	Reason                string              `json:"reason"`
	Retryable             bool                `json:"retryable"`
	Qualified             bool                `json:"qualified"`
	Provider              string              `json:"provider,omitempty"`
	OwnerType             string              `json:"owner_type,omitempty"`
	TargetRef             string              `json:"target_ref"`
	BaseCommit            string              `json:"base_commit,omitempty"`
	GitVersion            string              `json:"git_version,omitempty"`
	GitMeetsMinimum       bool                `json:"git_meets_minimum"`
	SupportsMergeTree     bool                `json:"supports_merge_tree"`
	SupportsAtomicPush    bool                `json:"supports_atomic_push"`
	SoleParentEnforceable bool                `json:"sole_parent_enforceable"`
	CompetingWritePaths   []string            `json:"competing_write_paths,omitempty"`
	Blockers              []string            `json:"blockers,omitempty"`
}

func cmdProbe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	repoDir := fs.String("repo", ".", "path to Git repository")
	targetRef := fs.String("ref", defaultTargetRef, "target protected ref to probe")
	requireQualified := fs.Bool("require-qualified", false, "fail closed (non-zero exit) unless target ref is qualified for enforced B2")

	// Optional live provider capability probing (GitHub / Forgejo, R49).
	ghOwner := fs.String("github-owner", "", "GitHub repository owner for live capability probe")
	ghRepo := fs.String("github-repo", "", "GitHub repository name for live capability probe")
	ghAPIURL := fs.String("github-api-url", "", "GitHub REST API base URL (defaults to https://api.github.com)")
	ghTokenEnv := fs.String("github-token-env", "GITHUB_TOKEN", "environment variable holding GitHub API token")
	pubActor := fs.String("publisher-actor", "", "designated authoritative publisher actor/app login on GitHub")

	fjURL := fs.String("forgejo-url", "", "Forgejo base URL for live capability probe")
	fjOwner := fs.String("forgejo-owner", "", "Forgejo repository owner")
	fjRepo := fs.String("forgejo-repo", "", "Forgejo repository name")
	fjTokenEnv := fs.String("forgejo-token-env", "FORGEJO_TOKEN", "environment variable holding Forgejo API token")
	pubUser := fs.String("publisher-username", "", "designated authoritative publisher username on Forgejo")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}
	if len(fs.Args()) > 0 {
		logDiag(stderr, *quiet, "unexpected positional arguments: %v", fs.Args())
		sum := probeSummary{
			Scope:     "probe",
			Mode:      oath.ModeObserve,
			Status:    oath.StatusPolicyViolation,
			Reason:    oath.ReasonPolicyViolation,
			TargetRef: *targetRef,
		}
		if *jsonOut {
			_ = emitJSON(stdout, sum)
		}
		return int(oath.ExitPolicyViolation)
	}

	ctx := context.Background()
	gp, err := gitplumb.New(*repoDir)
	if err != nil {
		logDiag(stderr, *quiet, "open repo: %v", err)
		sum := probeSummary{
			Scope:     "probe",
			Mode:      oath.ModeObserve,
			Status:    oath.StatusInconclusive,
			Reason:    oath.ReasonInfraFault,
			TargetRef: *targetRef,
			Blockers:  []string{err.Error()},
		}
		if *jsonOut {
			_ = emitJSON(stdout, sum)
		}
		return int(oath.ExitIncomplete)
	}

	pub := publish.NewPublisher(gp, nil, 0)
	qual, err := pub.QualifySetup(ctx, *targetRef, nil, false)
	if err != nil && (qual == nil || qual.Probe == nil) {
		logDiag(stderr, *quiet, "probe failed: %v", err)
		sum := probeSummary{
			Scope:     "probe",
			Mode:      oath.ModeObserve,
			Status:    oath.StatusInconclusive,
			Reason:    oath.ReasonInfraFault,
			Retryable: true,
			TargetRef: *targetRef,
		}
		if qual != nil {
			sum.Blockers = qual.Blockers
			sum.Reason = oath.SafeReasonCode(qual.ReasonCode)
		}
		if *jsonOut {
			_ = emitJSON(stdout, sum)
		}
		return int(oath.ExitIncomplete)
	}

	sum := probeSummary{
		Scope:     "probe",
		Mode:      qual.RecommendedMode,
		Status:    oath.StatusEligible,
		Reason:    oath.ReasonOK,
		Qualified: qual.Qualified,
		TargetRef: qual.TargetRef,
		Blockers:  append([]string(nil), qual.Blockers...),
	}
	if qual.Probe != nil {
		sum.BaseCommit = qual.Probe.BaseCommit
		sum.GitVersion = qual.Probe.GitVersion
		sum.GitMeetsMinimum = qual.Probe.GitMeetsMinimum
		sum.SupportsMergeTree = qual.Probe.SupportsMergeTree
		sum.SupportsAtomicPush = qual.Probe.SupportsAtomicPush
		sum.SoleParentEnforceable = qual.Probe.SoleParentEnforceable
		sum.CompetingWritePaths = append([]string(nil), qual.Probe.CompetingWritePaths...)
	}

	// Optional live provider capability probe (GitHub or Forgejo) replaces local-only
	// assumption of unverified writer with real branch protection / ruleset checks (R49).
	wantGH := strings.TrimSpace(*ghOwner) != "" || strings.TrimSpace(*ghRepo) != ""
	wantFJ := strings.TrimSpace(*fjURL) != "" || strings.TrimSpace(*fjOwner) != "" || strings.TrimSpace(*fjRepo) != ""
	if wantGH && wantFJ {
		sum.Status = oath.StatusPolicyViolation
		sum.Reason = oath.ReasonPolicyViolation
		sum.Qualified = false
		sum.Mode = oath.ModeObserve
		sum.Blockers = append(sum.Blockers, "cannot probe both GitHub and Forgejo simultaneously")
	} else if wantGH {
		sum.Provider = "github"
		client := &forge.GitHubClient{
			BaseURL:        strings.TrimSpace(*ghAPIURL),
			Token:          os.Getenv(strings.TrimSpace(*ghTokenEnv)),
			Owner:          strings.TrimSpace(*ghOwner),
			Repo:           strings.TrimSpace(*ghRepo),
			PublisherActor: strings.TrimSpace(*pubActor),
		}
		rep, pErr := client.ProbeRepoCapabilities(ctx, *targetRef)
		if pErr != nil {
			logDiag(stderr, *quiet, "github capability probe failed: %v", pErr)
			sum.Status = oath.StatusInconclusive
			sum.Reason = oath.ReasonWriterNotQualified
			sum.Retryable = true
			sum.Qualified = false
			sum.Mode = oath.ModeObserve
			sum.Blockers = append(sum.Blockers, fmt.Sprintf("github probe error: %v", pErr))
		} else {
			sum.OwnerType = rep.OwnerType
			sum.Mode = rep.RecommendedMode
			sum.CompetingWritePaths = append([]string(nil), rep.CompetingWritePaths...)
			sum.Blockers = append([]string(nil), rep.Blockers...)
			sum.SoleParentEnforceable = rep.RecommendedMode == oath.ModeEnforced && len(rep.Blockers) == 0 && len(rep.CompetingWritePaths) == 0
			sum.Qualified = sum.GitMeetsMinimum && sum.SoleParentEnforceable
			if !sum.Qualified {
				sum.Mode = oath.ModeObserve
			}
		}
	} else if wantFJ {
		sum.Provider = "forgejo"
		client := &forge.ForgejoClient{
			BaseURL:           strings.TrimSpace(*fjURL),
			Token:             os.Getenv(strings.TrimSpace(*fjTokenEnv)),
			Owner:             strings.TrimSpace(*fjOwner),
			Repo:              strings.TrimSpace(*fjRepo),
			PublisherUsername: strings.TrimSpace(*pubUser),
		}
		rep, pErr := client.ProbeCapabilities(ctx, *targetRef)
		if pErr != nil {
			logDiag(stderr, *quiet, "forgejo capability probe failed: %v", pErr)
			sum.Status = oath.StatusInconclusive
			sum.Reason = oath.ReasonWriterNotQualified
			sum.Retryable = true
			sum.Qualified = false
			sum.Mode = oath.ModeObserve
			sum.Blockers = append(sum.Blockers, fmt.Sprintf("forgejo probe error: %v", pErr))
		} else {
			sum.Mode = rep.RecommendedMode
			sum.CompetingWritePaths = append([]string(nil), rep.CompetingWritePaths...)
			sum.Blockers = append([]string(nil), rep.Blockers...)
			sum.SoleParentEnforceable = rep.RecommendedMode == oath.ModeEnforced && len(rep.Blockers) == 0 && len(rep.CompetingWritePaths) == 0
			sum.Qualified = sum.GitMeetsMinimum && sum.SoleParentEnforceable
			if !sum.Qualified {
				sum.Mode = oath.ModeObserve
			}
		}
	}

	if qual.Probe == nil || !qual.Probe.GitMeetsMinimum {
		sum.Status = oath.StatusInconclusive
		sum.Reason = oath.ReasonWriterNotQualified
		sum.Qualified = false
		sum.Mode = oath.ModeObserve
	}
	if *requireQualified && !sum.Qualified && sum.Status != oath.StatusPolicyViolation {
		sum.Status = oath.StatusInconclusive
		if len(sum.CompetingWritePaths) > 0 {
			sum.Reason = oath.ReasonCompetingWritePath
		} else {
			sum.Reason = oath.ReasonWriterNotQualified
		}
	}

	if *jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, *quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !*quiet {
		fmt.Fprintf(stdout, "probe: target=%s git=%s meets_min=%v recommended_mode=%s qualified=%v\n",
			sum.TargetRef, sum.GitVersion, sum.GitMeetsMinimum, sum.Mode, sum.Qualified)
		for _, b := range sum.Blockers {
			fmt.Fprintf(stdout, "  blocker: %s\n", b)
		}
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}
