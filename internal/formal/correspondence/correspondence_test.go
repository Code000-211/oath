package correspondence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func validRequest() CorrespondenceRequest {
	commit := "0123456789abcdef0123456789abcdef01234567"
	return CorrespondenceRequest{
		CandidateCommit: commit,
		ModelTheorems: []ModelTheoremRef{
			{
				TheoremID:     "Spec.guard_sound",
				Scope:         "model",
				Passed:        true,
				BuildTags:     []string{"purego", "release"},
				ConfigFlags:   map[string]string{"strict_mode": "true", "max_depth": "64"},
				OutcomeDigest: sha256Hex("model-outcome-1"),
			},
		},
		Fixtures: []FixtureResult{
			{ID: "fx.formal.1", Kind: "formal_fixtures", Executed: true, Passed: true},
			{ID: "fx.diff.1", Kind: "differential_fixtures", Executed: true, Passed: true},
		},
		RequiredFixtureIDs:        []string{"fx.formal.1", "fx.diff.1"},
		ImplementationBuildTags:   []string{"release", "purego"}, // order-independent
		ImplementationConfigFlags: map[string]string{"strict_mode": "true", "max_depth": "64"},
		Release: &ReleaseAttestation{
			Required:     true,
			TagName:      "v1.0.0",
			TagCommitOID: commit,
			EmbeddedSHA:  commit,
			BuildTags:    []string{"purego", "release"},
			BinaryDigest: sha256Hex("release-binary"),
			WorkflowPath: ".github/workflows/release.yml",
		},
	}
}

func TestVerifyCorrespondence_Valid(t *testing.T) {
	res, err := VerifyCorrespondence(validRequest())
	if err != nil {
		t.Fatalf("expected valid correspondence pass, got %v", err)
	}
	if !res.Passed || !res.ApprovedForImplementation || !res.ModelScopeOnly {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestVerifyCorrespondence_ModelTheoremCannotOverrideFixtureFailure(t *testing.T) {
	req := validRequest()
	req.Fixtures[0].Passed = false
	req.Fixtures[0].Reason = "assertion mismatch on edge case"

	res, err := VerifyCorrespondence(req)
	if err == nil || res.Passed || res.ApprovedForImplementation {
		t.Fatalf("expected fixture failure to block implementation, got res=%+v err=%v", res, err)
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonRequiredCaseFailed {
		t.Fatalf("expected ReasonRequiredCaseFailed, got %v", err)
	}
	if len(res.FailedFixtures) != 1 || res.FailedFixtures[0] != "fx.formal.1" {
		t.Fatalf("unexpected FailedFixtures: %v", res.FailedFixtures)
	}
}

func TestVerifyCorrespondence_MissingFixturesAndBadScopeRejected(t *testing.T) {
	// No fixtures at all.
	noFx := validRequest()
	noFx.Fixtures = nil
	if res, err := VerifyCorrespondence(noFx); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected missing fixtures to block implementation, got res=%+v err=%v", res, err)
	}

	// Required fixture missing.
	missFx := validRequest()
	missFx.RequiredFixtureIDs = append(missFx.RequiredFixtureIDs, "fx.formal.missing")
	if res, err := VerifyCorrespondence(missFx); err == nil || len(res.MissingFixtures) != 1 {
		t.Fatalf("expected missing required fixture rejection, got res=%+v err=%v", res, err)
	}

	// Model theorem claiming implementation scope rejected.
	badScope := validRequest()
	badScope.ModelTheorems[0].Scope = "implementation"
	if res, err := VerifyCorrespondence(badScope); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected non-model scope to be rejected, got res=%+v err=%v", res, err)
	}
}

func TestVerifyCorrespondence_FlagAndTagMismatchesBlocked(t *testing.T) {
	// Build tag mismatch.
	badTags := validRequest()
	badTags.ImplementationBuildTags = []string{"purego", "debug"}
	res, err := VerifyCorrespondence(badTags)
	if err == nil || res.ApprovedForImplementation || len(res.FlagMismatches) == 0 {
		t.Fatalf("expected build tag mismatch rejection, got res=%+v err=%v", res, err)
	}

	// Config flag value mismatch.
	badFlag := validRequest()
	badFlag.ImplementationConfigFlags["max_depth"] = "32"
	res, err = VerifyCorrespondence(badFlag)
	if err == nil || res.ApprovedForImplementation || len(res.FlagMismatches) == 0 {
		t.Fatalf("expected config flag mismatch rejection, got res=%+v err=%v", res, err)
	}

	// Extra config flag in implementation.
	extraFlag := validRequest()
	extraFlag.ImplementationConfigFlags["unsafe_bypass"] = "true"
	res, err = VerifyCorrespondence(extraFlag)
	if err == nil || res.ApprovedForImplementation || len(res.FlagMismatches) == 0 {
		t.Fatalf("expected extra config flag rejection, got res=%+v err=%v", res, err)
	}
}

func TestVerifyCorrespondence_ReleaseAttestationChecks(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ReleaseAttestation)
	}{
		{
			name: "tag_commit_mismatch",
			mutate: func(r *ReleaseAttestation) {
				r.TagCommitOID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			},
		},
		{
			name: "embedded_github_sha_mismatch",
			mutate: func(r *ReleaseAttestation) {
				r.EmbeddedSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			},
		},
		{
			name: "release_build_tags_mismatch",
			mutate: func(r *ReleaseAttestation) {
				r.BuildTags = []string{"purego", "release", "extra_unverified"}
			},
		},
		{
			name: "missing_binary_digest",
			mutate: func(r *ReleaseAttestation) {
				r.BinaryDigest = "not-a-sha256"
			},
		},
		{
			name: "missing_tag_name",
			mutate: func(r *ReleaseAttestation) {
				r.TagName = ""
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validRequest()
			tc.mutate(req.Release)
			res, err := VerifyCorrespondence(req)
			if err == nil || res.Passed || res.ApprovedForImplementation || len(res.ReleaseMismatches) == 0 {
				t.Fatalf("expected release attestation %s failure, got res=%+v err=%v", tc.name, res, err)
			}
		})
	}
}

func TestVerifyCorrespondence_P1_12_BindingsAndWorkflow(t *testing.T) {
	// Empty RequiredFixtureIDs with no explicit FixtureIDs rejected.
	noBind := validRequest()
	noBind.RequiredFixtureIDs = nil
	if res, err := VerifyCorrespondence(noBind); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected unbound single theorem rejected, got res=%+v err=%v", res, err)
	}

	// Multiple theorems without explicit FixtureIDs rejected even if RequiredFixtureIDs is set.
	multiUnbound := validRequest()
	multiUnbound.ModelTheorems = append(multiUnbound.ModelTheorems, ModelTheoremRef{
		TheoremID:     "Spec.other_thm",
		Scope:         "model",
		Passed:        true,
		BuildTags:     []string{"purego", "release"},
		ConfigFlags:   map[string]string{"strict_mode": "true", "max_depth": "64"},
		OutcomeDigest: sha256Hex("model-outcome-2"),
	})
	if res, err := VerifyCorrespondence(multiUnbound); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected multiple unbound theorems rejected, got res=%+v err=%v", res, err)
	}

	// Multiple theorems WITH explicit FixtureIDs bound to passing fixtures pass.
	multiBound := multiUnbound
	multiBound.ModelTheorems[0].FixtureIDs = []string{"fx.formal.1"}
	multiBound.ModelTheorems[1].FixtureIDs = []string{"fx.diff.1"}
	if res, err := VerifyCorrespondence(multiBound); err != nil || !res.Passed || !res.ApprovedForImplementation {
		t.Fatalf("expected explicitly bound multiple theorems to pass, got res=%+v err=%v", res, err)
	}

	// Explicit FixtureID referencing missing fixture rejected.
	missingBound := multiBound
	missingBound.ModelTheorems[1].FixtureIDs = []string{"fx.nonexistent"}
	if res, err := VerifyCorrespondence(missingBound); err == nil || res.ApprovedForImplementation {
		t.Fatalf("expected missing bound fixture rejected, got res=%+v err=%v", res, err)
	}

	// Disallowed / missing / traversal Release.WorkflowPath rejected.
	for _, wf := range []string{"", ".github/workflows/evil.yml", "../release.yml", "/.github/workflows/release.yml"} {
		badWF := validRequest()
		badWF.Release.WorkflowPath = wf
		if res, err := VerifyCorrespondence(badWF); err == nil || res.ApprovedForImplementation || len(res.ReleaseMismatches) == 0 {
			t.Fatalf("expected workflow_path %q rejected, got res=%+v err=%v", wf, res, err)
		}
	}

	// Custom AllowedWorkflowPaths allowlist permits matching path.
	customWF := validRequest()
	customWF.AllowedWorkflowPaths = []string{".github/workflows/signed-release.yml"}
	customWF.Release.WorkflowPath = ".github/workflows/signed-release.yml"
	if res, err := VerifyCorrespondence(customWF); err != nil || !res.Passed {
		t.Fatalf("expected custom allowed workflow path to pass, got res=%+v err=%v", res, err)
	}
}

func TestVerifyCorrespondence_P2_05_FailedTheoremStatus(t *testing.T) {
	req := validRequest()
	req.ModelTheorems[0].Passed = false
	res, err := VerifyCorrespondence(req)
	if err == nil || res.Passed || res.ApprovedForImplementation {
		t.Fatalf("expected failed model theorem rejection, got res=%+v err=%v", res, err)
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.Status != oath.StatusFailed || ge.ReasonCode != oath.ReasonRequiredCaseFailed {
		t.Fatalf("expected StatusFailed/ReasonRequiredCaseFailed for failed model theorem, got err=%v", err)
	}
}
