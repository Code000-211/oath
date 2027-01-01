package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/pkg/oath"
)

type initSummary struct {
	Scope          string              `json:"scope"`
	Mode           oath.DeploymentMode `json:"mode"`
	Status         oath.GateStatus     `json:"status"`
	Reason         string              `json:"reason"`
	Retryable      bool                `json:"retryable"`
	Advisory       bool                `json:"advisory"`
	TrustGranted   bool                `json:"trust_granted"`
	HooksInstalled bool                `json:"hooks_installed"`
	OutPath        string              `json:"out_path,omitempty"`
	Policy         *oath.Policy        `json:"policy,omitempty"`
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	repoDir := fs.String("repo", ".", "path to Git repository")
	targetRef := fs.String("ref", defaultTargetRef, "target protected ref")
	projectID := fs.String("project", "", "project identifier (defaults to repo directory basename)")
	outPath := fs.String("out", "", "optional path to write proposed starter policy JSON (never overwrites existing file)")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}

	absRepo, err := filepath.Abs(*repoDir)
	if err != nil {
		logDiag(stderr, *quiet, "resolve repo path: %v", err)
		return int(oath.ExitIncomplete)
	}
	proj := *projectID
	if proj == "" {
		proj = filepath.Base(absRepo)
	}

	var saltBytes [16]byte
	if _, err := rand.Read(saltBytes[:]); err != nil {
		logDiag(stderr, *quiet, "generate salt: %v", err)
		return int(oath.ExitIncomplete)
	}

	pol := oath.Policy{
		SchemaVersion:    oath.SchemaVersionPolicy,
		ProjectID:        proj,
		TargetRef:        *targetRef,
		Mode:             oath.ModeObserve,
		StrictMode:       false,
		TrustEpoch:       1,
		Salt:             "salt-" + hex.EncodeToString(saltBytes[:]),
		SpecRootPrefixes: []string{".oath/spec-chain", ".oath/policy.json", ".oath/allowed_signers", ".oath/revocations"},
		EvidencePrefixes: []string{".oath/evidence", ".oath/receipts", ".oath/audit"},
		DefaultProfile:   "go-core",
		RequiredProfiles: []string{"go-core"},
		RequiredVerifiers: []string{"go-test"},
		HardFloors: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
			ProvenanceRequired:   false,
			FreshnessRequired:    true,
			RawDigestsRequired:   true,
		},
		DefaultNewCaseFloor: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
			FreshnessRequired:    true,
		},
		RequiredReviewQuorum: 1,
		RequirePersonalSig:   true,
		MaxInfraRetries:      1,
		GlobalWorkerBudget:   4,
	}

	raw, err := json.MarshalIndent(pol, "", "  ")
	if err != nil {
		logDiag(stderr, *quiet, "marshal starter policy: %v", err)
		return int(oath.ExitIncomplete)
	}
	// Self-verify starter policy parses cleanly through policy.Engine.
	parsed, err := policy.NewEngine().ParsePolicy(raw)
	if err != nil {
		logDiag(stderr, *quiet, "validate starter policy: %v", err)
		return int(oath.ExitIncomplete)
	}

	if *outPath != "" {
		if _, statErr := os.Stat(*outPath); statErr == nil {
			logDiag(stderr, *quiet, "refusing to overwrite existing file %q", *outPath)
			if *jsonOut {
				_ = emitJSON(stdout, initSummary{
					Scope:  "init",
					Mode:   oath.ModeObserve,
					Status: oath.StatusPolicyViolation,
					Reason: oath.ReasonPolicyViolation,
				})
			}
			return int(oath.ExitPolicyViolation)
		}
		if err := writeFileAtomic(*outPath, append(raw, '\n'), 0o644); err != nil {
			logDiag(stderr, *quiet, "write starter policy %q: %v", *outPath, err)
			return int(oath.ExitIncomplete)
		}
	}

	sum := initSummary{
		Scope:          "init",
		Mode:           oath.ModeObserve,
		Status:         oath.StatusEligible,
		Reason:         oath.ReasonOK,
		Advisory:       true,
		TrustGranted:   false,
		HooksInstalled: false,
		OutPath:        *outPath,
		Policy:         parsed,
	}
	if *jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, *quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !*quiet {
		if *outPath != "" {
			fmt.Fprintf(stdout, "init: wrote proposed starter policy to %s (advisory only; no trust granted, no hooks installed)\n", *outPath)
		} else {
			fmt.Fprintln(stdout, string(raw))
		}
	}
	return int(oath.ExitSuccess)
}
