package speculation

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/pkg/oath"
)

func initStackRepo(t *testing.T) (repo string, baseOID, c1, t1, c2, t2, c3, t3 string) {
	t.Helper()
	repo = t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-b", "main")
	write("src.go", "package main\nfunc main() {}\n")
	run("add", ".")
	run("commit", "-m", "B")
	baseOID = run("rev-parse", "HEAD")

	run("checkout", "--detach", baseOID)
	write("src.go", "package main\n// s1\nfunc main() {}\n")
	run("add", ".")
	run("commit", "-m", "C1")
	c1 = run("rev-parse", "HEAD")
	t1 = run("rev-parse", "HEAD^{tree}")

	write("src.go", "package main\n// s1+s2\nfunc main() {}\n")
	run("add", ".")
	run("commit", "-m", "C2")
	c2 = run("rev-parse", "HEAD")
	t2 = run("rev-parse", "HEAD^{tree}")

	write("src.go", "package main\n// s1+s2+s3\nfunc main() {}\n")
	run("add", ".")
	run("commit", "-m", "C3")
	c3 = run("rev-parse", "HEAD")
	t3 = run("rev-parse", "HEAD^{tree}")

	run("checkout", "main")
	return
}

func testPolicy() *oath.Policy {
	floor := oath.AssuranceDimensions{
		MinIsolationTier:   oath.Tier1,
		OracleIndependence: "protected_blackbox",
		EvidenceKind:       "go_test_json",
		CoverageMode:       "enumerated",
	}
	return &oath.Policy{
		SchemaVersion:       oath.SchemaVersionPolicy,
		ProjectID:           "proj-spec",
		TargetRef:           "refs/heads/main",
		Mode:                oath.ModeEnforced,
		TrustEpoch:          1,
		Salt:                "salt-1",
		SpecRootPrefixes:    []string{".oath/spec-chain/"},
		EvidencePrefixes:    []string{".oath/evidence/"},
		DefaultProfile:      "core",
		RequiredProfiles:    []string{"core"},
		RequiredVerifiers:   []string{"go-test"},
		HardFloors:          floor,
		DefaultNewCaseFloor: floor,
	}
}

func makeCase(id string) oath.InventoryCase {
	return oath.InventoryCase{
		ID:           id,
		Suite:        "pkg",
		Leaf:         id,
		Purpose:      "unit",
		Profile:      "core",
		PlatformRule: oath.PlatformRule{RequiredPlatforms: []string{"linux/amd64"}},
		Commitment: oath.AssuranceDimensions{
			MinIsolationTier:   oath.Tier1,
			OracleIndependence: "protected_blackbox",
			EvidenceKind:       "go_test_json",
			CoverageMode:       "enumerated",
		},
	}
}

func makeObservedPass(id string) oath.ObservedCase {
	return oath.ObservedCase{
		ID:            id,
		Package:       "pkg",
		Test:          id,
		Leaf:          id,
		Purpose:       "unit",
		Status:        oath.CasePass,
		TerminalCount: 1,
		Platform:      "linux/amd64",
		Independent:   true,
	}
}

func TestAddThenRemoveAcrossS1AndS2IsCaught(t *testing.T) {
	ctx := context.Background()
	repo, baseOID, c1, t1, c2, t2, _, _ := initStackRepo(t)
	gc, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(gc, policy.NewEngine())
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy()
	baseCase := makeCase("pkg::TestBase")
	newCase := makeCase("pkg::TestAddedInS1")

	initial := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "core",
		Platform:      "linux/amd64",
		Cases:         []oath.InventoryCase{baseCase},
	}

	stack := []StackedTransition{
		{
			ID:                "S1",
			BaseCommit:        baseOID,
			CandidateCommit:   c1,
			CandidateTree:     t1,
			Policy:            pol,
			Platform:          "linux/amd64",
			ApprovedAdditions: []oath.InventoryCase{newCase},
			ObservedCases:     []oath.ObservedCase{makeObservedPass("pkg::TestBase"), makeObservedPass("pkg::TestAddedInS1")},
		},
		{
			ID:              "S2",
			BaseCommit:      c1,
			CandidateCommit: c2,
			CandidateTree:   t2,
			Policy:          pol,
			Platform:        "linux/amd64",
			// Silently omits pkg::TestAddedInS1!
			ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")},
		},
	}

	results, _, err := eng.EvaluateStack(ctx, initial, stack, nil)
	if err != nil {
		t.Fatalf("EvaluateStack failed: %v", err)
	}
	if !results[0].Passed {
		t.Fatalf("expected S1 to pass, got %+v", results[0])
	}
	if results[1].Passed {
		t.Fatalf("expected S2 to FAIL because pkg::TestAddedInS1 propagated from S1->S2 was silently dropped!")
	}
	if results[1].ReasonCode != oath.ReasonRequiredCaseMissing {
		t.Fatalf("expected ReasonRequiredCaseMissing, got %q", results[1].ReasonCode)
	}
}

func TestSuffixInvalidationAndOrderedPublicationTreeMatch(t *testing.T) {
	ctx := context.Background()
	repo, baseOID, c1, t1, c2, t2, c3, t3 := initStackRepo(t)
	gc, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(gc, policy.NewEngine())
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy()
	baseCase := makeCase("pkg::TestBase")
	initial := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "core",
		Platform:      "linux/amd64",
		Cases:         []oath.InventoryCase{baseCase},
	}

	stack := []StackedTransition{
		{ID: "S1", BaseCommit: baseOID, CandidateCommit: c1, CandidateTree: t1, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, Revision: 1},
		{ID: "S2", BaseCommit: c1, CandidateCommit: c2, CandidateTree: t2, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, Revision: 1},
		{ID: "S3", BaseCommit: c2, CandidateCommit: c3, CandidateTree: t3, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, Revision: 1},
	}

	res1, cache1, err := eng.EvaluateStack(ctx, initial, stack, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res1 {
		if !r.Passed || !r.Recomputed {
			t.Fatalf("expected pass+recomputed on first run, got %+v", r)
		}
	}

	// Re-run with unchanged inputs: all cached, zero recomputations.
	res2, cache2, err := eng.EvaluateStack(ctx, initial, stack, cache1)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res2 {
		if r.Recomputed {
			t.Fatalf("expected cache hit for unchanged %s", r.ID)
		}
	}

	// Modify S2 revision: S1 stays cached, S2 AND dependent suffix S3 are invalidated & recomputed!
	stack[1].Revision = 2
	res3, _, err := eng.EvaluateStack(ctx, initial, stack, cache2)
	if err != nil {
		t.Fatal(err)
	}
	if res3[0].Recomputed {
		t.Fatalf("S1 should remain cached when only S2 changed")
	}
	if !res3[1].Recomputed || !res3[2].Recomputed {
		t.Fatalf("S2 and suffix S3 must both be invalidated and recomputed: S2=%v S3=%v", res3[1].Recomputed, res3[2].Recomputed)
	}
	if res3[2].InvalidatedBy != "S2" {
		t.Fatalf("expected S3 InvalidatedBy=S2, got %q", res3[2].InvalidatedBy)
	}

	// Ordered publication refuses mismatched signed candidate tree on S2 after S1 lands.
	badStack := append([]StackedTransition(nil), stack...)
	badStack[1].CandidateTree = strings.Repeat("f", 64)
	badPub, err := eng.PublishOrdered(ctx, "refs/heads/main", baseOID, res3, badStack)
	if err == nil {
		t.Fatalf("expected tree mismatch rejection in PublishOrdered")
	}
	if badPub.FailedID != "S2" || len(badPub.PublishedIDs) != 1 || badPub.PublishedIDs[0] != "S1" {
		t.Fatalf("expected S1 published and S2 rejected, got %+v", badPub)
	}

	// Reset ref to baseOID and verify clean ordered publication S1 -> S2 -> S3.
	if err := gc.ConditionalUpdateRef(ctx, "refs/heads/main", baseOID, c1); err != nil {
		t.Fatalf("reset ref failed: %v", err)
	}
	pubRes, err := eng.PublishOrdered(ctx, "refs/heads/main", baseOID, res3, stack)
	if err != nil {
		t.Fatalf("PublishOrdered failed: %v", err)
	}
	if len(pubRes.PublishedIDs) != 3 || pubRes.PublishedIDs[0] != "S1" || pubRes.PublishedIDs[2] != "S3" {
		t.Fatalf("unexpected publish order: %+v", pubRes)
	}
	live, err := gc.RevParse(ctx, "refs/heads/main")
	if err != nil || live != c3 {
		t.Fatalf("expected refs/heads/main at C3 (%s), got %s err=%v", c3, live, err)
	}
}

func TestBisectionMonotonicProofAndNonMonotonicRefusal(t *testing.T) {
	ctx := context.Background()
	repo, baseOID, c1, t1, c2, t2, c3, t3 := initStackRepo(t)
	gc, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(gc, policy.NewEngine())
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy()
	stack := []StackedTransition{
		{ID: "S1", BaseCommit: baseOID, CandidateCommit: c1, CandidateTree: t1, Policy: pol},
		{ID: "S2", BaseCommit: c1, CandidateCommit: c2, CandidateTree: t2, Policy: pol},
		{ID: "S3", BaseCommit: c2, CandidateCommit: c3, CandidateTree: t3, Policy: pol},
	}

	// Non-monotonic predicate: fails at S1..S2 (len 2), PASSES at S1..S3 (len 3)!
	nonMonoPred := func(_ context.Context, prefix []StackedTransition) (bool, *TransitionEvalResult, error) {
		return len(prefix) == 2, nil, nil
	}

	// Without monotonic proof: MUST refuse bisection and evaluate all prefixes, catching len==2 failure!
	refused, err := eng.BisectFailure(ctx, oath.Inventory{}, stack, nonMonoPred, nil)
	if err != nil {
		t.Fatal(err)
	}
	if refused.UsedBisection || refused.RefusedReason != "monotonic_proof_required" {
		t.Fatalf("expected bisection refusal without proof, got %+v", refused)
	}
	if refused.EvaluationsCount != 3 || refused.FirstFailingID != "S2" {
		t.Fatalf("expected full evaluation catching S2, got %+v", refused)
	}

	// Explicit VerifiedMonotonic=false must also refuse bisection!
	refused2, err := eng.BisectFailure(ctx, oath.Inventory{}, stack, nonMonoPred, &MonotonicProof{
		VerifiedMonotonic: false,
		ProofID:           "p0",
		Method:            "heuristic",
		DomainDigest:      "d0",
		AttestedBy:        "checker",
	})
	if err != nil {
		t.Fatal(err)
	}
	if refused2.UsedBisection {
		t.Fatalf("expected refusal when VerifiedMonotonic=false")
	}

	// Proven monotonic predicate: fails for len >= 2 -> bisection succeeds in O(log n).
	monoPred := func(_ context.Context, prefix []StackedTransition) (bool, *TransitionEvalResult, error) {
		return len(prefix) >= 2, nil, nil
	}
	proof := &MonotonicProof{
		VerifiedMonotonic: true,
		ProofID:           "mono-proof-1",
		Method:            "formal_monotonicity",
		DomainDigest:      strings.Repeat("a", 64),
		AttestedBy:        "oath-proof-checker",
	}
	bisected, err := eng.BisectFailure(ctx, oath.Inventory{}, stack, monoPred, proof)
	if err != nil {
		t.Fatal(err)
	}
	if !bisected.UsedBisection || bisected.FirstFailingID != "S2" || bisected.FirstFailingIndex != 1 {
		t.Fatalf("expected monotonic bisection to pinpoint S2, got %+v", bisected)
	}
}
