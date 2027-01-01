package speculation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

type testSigner struct {
	priv   ed25519.PrivateKey
	signer oath.SignerIdentity
}

func makeSpecTestSigner(t *testing.T, principal, role string, namespaces []string) testSigner {
	t.Helper()
	_, priv, pubSSH, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, keyID, err := receipt.ParseOpenSSHPublicKey(pubSSH)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{
		priv: priv,
		signer: oath.SignerIdentity{
			Principal:  principal,
			KeyID:      keyID,
			PublicKey:  pubSSH,
			Role:       role,
			Namespaces: namespaces,
		},
	}
}

func signAdmissionForStack(t *testing.T, s testSigner, targetRef, baseOID, candOID, candTree string, now time.Time, expiresAt *time.Time, epoch oath.Counter) (*oath.DSSEEnvelope, *oath.AdmissionReceipt) {
	t.Helper()
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "core",
		Platform:      "linux/amd64",
		Cases:         []oath.InventoryCase{makeCase("pkg::TestBase")},
	}
	rec := oath.AdmissionReceipt{
		SchemaVersion:        oath.SchemaVersionAdmission,
		ProjectID:            "proj-spec",
		TargetRef:            targetRef,
		BaseCommit:           baseOID,
		CandidateCommit:      candOID,
		CandidateTree:        candTree,
		SourceManifestDigest: strings.Repeat("a", 64),
		View:                 oath.AuthoritativeView{Mode: "git_only", BaseCommit: baseOID, ViewDigest: strings.Repeat("b", 64)},
		ActivePolicyDigest:   strings.Repeat("c", 64),
		ProposedPolicyDigest: strings.Repeat("c", 64),
		ExpectedSpecDigest:   strings.Repeat("d", 64),
		ActualSpecDigest:     strings.Repeat("d", 64),
		TrustEpoch:           epoch,
		RequiredSigners:      []string{s.signer.Principal},
		AssignmentSnapshot:   oath.AssignmentSnapshot{SnapshotID: "snap-1", AuthoritativeLookup: true, AuthoritativeAbsent: true},
		RequiredProfiles:     []string{"core"},
		RequiredVerifiers:    []string{"go-test"},
		ExpectedInventory:    inv,
		ObservedCases:        []oath.ObservedCase{makeObservedPass("pkg::TestBase")},
		NextInventory:        inv,
		SealedGroupIDs:       []string{"grp-1"},
		SealedRunIDs:         []string{"run-1"},
		ImplEvidenceDigests:  []string{strings.Repeat("e", 64)},
		ExpiresAt:            expiresAt,
		Status:               oath.StatusEligible,
		IssuedAt:             now,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	dig, err := receipt.SHA256Canonical(&rec)
	if err != nil {
		t.Fatal(err)
	}
	stmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: rec.ProjectID, Digest: map[string]string{"sha256": dig}}},
		PredicateType: oath.PredicateTypeAdmission,
		Predicate:     canon,
	}
	env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceAdmission, s.signer.KeyID, s.priv)
	if err != nil {
		t.Fatal(err)
	}
	return env, &rec
}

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
	pub := makeSpecTestSigner(t, "pub-alice", "publisher", []string{oath.SSHSIGNamespaceAdmission})
	now := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	eng, err := NewEngineWithConfig(EngineConfig{
		Git:              gc,
		Policy:           policy.NewEngine(),
		AllowedSigners:   []oath.SignerIdentity{pub.signer},
		ActiveTrustEpoch: 1,
		NowFn:            func() time.Time { return now },
	})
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

	env1, rec1 := signAdmissionForStack(t, pub, "refs/heads/main", baseOID, c1, t1, now, &exp, 1)
	env2, rec2 := signAdmissionForStack(t, pub, "refs/heads/main", c1, c2, t2, now, &exp, 1)
	env3, rec3 := signAdmissionForStack(t, pub, "refs/heads/main", c2, c3, t3, now, &exp, 1)

	stack := []StackedTransition{
		{ID: "S1", BaseCommit: baseOID, CandidateCommit: c1, CandidateTree: t1, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, ReceiptEnvelope: env1, Receipt: rec1, Revision: 1},
		{ID: "S2", BaseCommit: c1, CandidateCommit: c2, CandidateTree: t2, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, ReceiptEnvelope: env2, Receipt: rec2, Revision: 1},
		{ID: "S3", BaseCommit: c2, CandidateCommit: c3, CandidateTree: t3, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, ReceiptEnvelope: env3, Receipt: rec3, Revision: 1},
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
	prover := makeSpecTestSigner(t, "oath-proof-checker", "verifier", []string{oath.SSHSIGNamespaceSpec})
	now := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	eng, err := NewEngineWithConfig(EngineConfig{
		Git:              gc,
		Policy:           policy.NewEngine(),
		AllowedSigners:   []oath.SignerIdentity{prover.signer},
		ActiveTrustEpoch: 1,
		NowFn:            func() time.Time { return now },
	})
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

	// Without monotonic proof: MUST return ErrMonotonicProofRequired, refuse bisection, and evaluate all prefixes!
	refused, err := eng.BisectFailure(ctx, oath.Inventory{}, stack, nonMonoPred, nil)
	if !errors.Is(err, ErrMonotonicProofRequired) {
		t.Fatalf("expected ErrMonotonicProofRequired, got %v", err)
	}
	if refused.UsedBisection || refused.RefusedReason != "monotonic_proof_required" {
		t.Fatalf("expected bisection refusal without proof, got %+v", refused)
	}
	if refused.EvaluationsCount != 3 || refused.FirstFailingID != "S2" {
		t.Fatalf("expected full evaluation catching S2, got %+v", refused)
	}

	// Explicit VerifiedMonotonic=false must also refuse bisection and return ErrMonotonicProofRequired!
	refused2, err := eng.BisectFailure(ctx, oath.Inventory{}, stack, nonMonoPred, &MonotonicProof{
		VerifiedMonotonic: false,
		ProofID:           "p0",
		Method:            "heuristic",
		DomainDigest:      "d0",
		AttestedBy:        "checker",
	})
	if !errors.Is(err, ErrMonotonicProofRequired) {
		t.Fatalf("expected ErrMonotonicProofRequired for unverified proof, got %v", err)
	}
	if refused2.UsedBisection {
		t.Fatalf("expected refusal when VerifiedMonotonic=false")
	}

	// Unsigned / wrong-domain proof claiming VerifiedMonotonic=true MUST be rejected!
	unsignedProof := &MonotonicProof{
		VerifiedMonotonic: true,
		ProofID:           "forged-1",
		Method:            "formal_monotonicity",
		DomainDigest:      strings.Repeat("a", 64),
		AttestedBy:        "oath-proof-checker",
	}
	refused3, err := eng.BisectFailure(ctx, oath.Inventory{}, stack, nonMonoPred, unsignedProof)
	if !errors.Is(err, ErrMonotonicProofRequired) || refused3.UsedBisection {
		t.Fatalf("expected ErrMonotonicProofRequired for unsigned proof, got res=%+v err=%v", refused3, err)
	}

	// Proven monotonic predicate with SSHSIG-signed proof bound to StackDomainDigest(stack) succeeds in O(log n).
	monoPred := func(_ context.Context, prefix []StackedTransition) (bool, *TransitionEvalResult, error) {
		return len(prefix) >= 2, nil, nil
	}
	domDig, err := StackDomainDigest(stack)
	if err != nil {
		t.Fatal(err)
	}
	proof := &MonotonicProof{
		VerifiedMonotonic: true,
		ProofID:           "mono-proof-1",
		Method:            "formal_monotonicity",
		DomainDigest:      domDig,
		AttestedBy:        prover.signer.Principal,
		KeyID:             prover.signer.KeyID,
	}
	pDig, err := MonotonicProofDigest(proof)
	if err != nil {
		t.Fatal(err)
	}
	sigPEM, err := receipt.SignSSHSIG(prover.priv, oath.SSHSIGNamespaceSpec, []byte(pDig))
	if err != nil {
		t.Fatal(err)
	}
	proof.SignaturePEM = string(sigPEM)
	bisected, err := eng.BisectFailure(ctx, oath.Inventory{}, stack, monoPred, proof)
	if err != nil {
		t.Fatalf("expected valid signed monotonic proof to succeed: %v", err)
	}
	if !bisected.UsedBisection || bisected.FirstFailingID != "S2" || bisected.FirstFailingIndex != 1 {
		t.Fatalf("expected monotonic bisection to pinpoint S2, got %+v", bisected)
	}
}

func TestP008P009P109SpeculationSecurityRegressions(t *testing.T) {
	ctx := context.Background()
	repo, baseOID, c1, t1, c2, t2, c3, t3 := initStackRepo(t)
	gc, err := gitplumb.New(repo)
	if err != nil {
		t.Fatal(err)
	}
	pub := makeSpecTestSigner(t, "pub-spec", "publisher", []string{oath.SSHSIGNamespaceAdmission})
	now := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	past := now.Add(-time.Minute)
	eng, err := NewEngineWithConfig(EngineConfig{
		Git:              gc,
		Policy:           policy.NewEngine(),
		AllowedSigners:   []oath.SignerIdentity{pub.signer},
		ActiveTrustEpoch: 2,
		NowFn:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	pol := testPolicy()
	pol.TrustEpoch = 2
	baseCase := makeCase("pkg::TestBase")
	initial := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       "core",
		Platform:      "linux/amd64",
		Cases:         []oath.InventoryCase{baseCase},
	}

	// --- P0-08: ChangeClassReviewRequired (go.mod / .github/workflows/*) MUST NOT pass! ---
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("checkout", "--detach", baseOID)
	wfDir := filepath.Join(repo, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "ci.yml"), []byte("name: evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "touch workflow")
	wfCommit := runGit("rev-parse", "HEAD")
	wfTree := runGit("rev-parse", "HEAD^{tree}")
	runGit("checkout", "main")

	wfEnv, wfRec := signAdmissionForStack(t, pub, "refs/heads/main", baseOID, wfCommit, wfTree, now, &exp, 2)
	wfStack := []StackedTransition{
		{
			ID: "S-wf", BaseCommit: baseOID, CandidateCommit: wfCommit, CandidateTree: wfTree,
			Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")},
			ReceiptEnvelope: wfEnv, Receipt: wfRec,
		},
	}
	wfRes, _, err := eng.EvaluateStack(ctx, initial, wfStack, nil)
	if err != nil {
		t.Fatal(err)
	}
	if wfRes[0].Passed {
		t.Fatalf("P0-08: workflow modification (ChangeClassReviewRequired) MUST fail evaluation!")
	}
	if wfRes[0].ReasonCode != oath.ReasonControlChangeUnapproved {
		t.Fatalf("expected ReasonControlChangeUnapproved, got %q", wfRes[0].ReasonCode)
	}

	// --- P1-09: Policy tightening on S2 invalidates S2 and suffix S3 ---
	env1, rec1 := signAdmissionForStack(t, pub, "refs/heads/main", baseOID, c1, t1, now, &exp, 2)
	env2, rec2 := signAdmissionForStack(t, pub, "refs/heads/main", c1, c2, t2, now, &exp, 2)
	env3, rec3 := signAdmissionForStack(t, pub, "refs/heads/main", c2, c3, t3, now, &exp, 2)
	stack := []StackedTransition{
		{ID: "S1", BaseCommit: baseOID, CandidateCommit: c1, CandidateTree: t1, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, ReceiptEnvelope: env1, Receipt: rec1},
		{ID: "S2", BaseCommit: c1, CandidateCommit: c2, CandidateTree: t2, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, ReceiptEnvelope: env2, Receipt: rec2},
		{ID: "S3", BaseCommit: c2, CandidateCommit: c3, CandidateTree: t3, Policy: pol, Platform: "linux/amd64", ObservedCases: []oath.ObservedCase{makeObservedPass("pkg::TestBase")}, ReceiptEnvelope: env3, Receipt: rec3},
	}
	_, cache1, err := eng.EvaluateStack(ctx, initial, stack, nil)
	if err != nil {
		t.Fatal(err)
	}
	tightPol := *pol
	tightPol.StrictMode = true
	tightPol.ControlPatterns = []string{"src.go"}
	stack[1].Policy = &tightPol
	tightRes, _, err := eng.EvaluateStack(ctx, initial, stack, cache1)
	if err != nil {
		t.Fatal(err)
	}
	if tightRes[0].Recomputed {
		t.Fatalf("S1 should remain cached")
	}
	if !tightRes[1].Recomputed || !tightRes[2].Recomputed {
		t.Fatalf("P1-09: policy tightening on S2 must invalidate S2 and S3! S2=%v S3=%v", tightRes[1].Recomputed, tightRes[2].Recomputed)
	}
	if tightRes[2].InvalidatedBy != "S2" {
		t.Fatalf("expected S3 InvalidatedBy=S2, got %q", tightRes[2].InvalidatedBy)
	}

	// Restore clean pol for P0-09 PublishOrdered negative tests.
	stack[1].Policy = pol
	cleanRes, _, err := eng.EvaluateStack(ctx, initial, stack, nil)
	if err != nil {
		t.Fatal(err)
	}

	// (a) Non-refs/heads/* rejected.
	if _, err := eng.PublishOrdered(ctx, "refs/oath/forged", baseOID, cleanRes, stack); err == nil {
		t.Fatalf("expected non-refs/heads targetRef rejected")
	}
	// (b) Mismatched results[i] vs stack[i] rejected.
	swappedRes := append([]TransitionEvalResult(nil), cleanRes...)
	swappedRes[0].ID = "DIFFERENT"
	if _, err := eng.PublishOrdered(ctx, "refs/heads/main", baseOID, swappedRes, stack); err == nil {
		t.Fatalf("expected mismatched results[i] rejected")
	}
	// (c) Nil ReceiptEnvelope rejected.
	noEnvStack := append([]StackedTransition(nil), stack...)
	noEnvStack[0].ReceiptEnvelope = nil
	if _, err := eng.PublishOrdered(ctx, "refs/heads/main", baseOID, cleanRes, noEnvStack); err == nil {
		t.Fatalf("expected nil ReceiptEnvelope rejected")
	}
	// (d) Expired receipt rejected.
	expEnv, expRec := signAdmissionForStack(t, pub, "refs/heads/main", baseOID, c1, t1, now, &past, 2)
	expStack := append([]StackedTransition(nil), stack...)
	expStack[0].ReceiptEnvelope = expEnv
	expStack[0].Receipt = expRec
	if _, err := eng.PublishOrdered(ctx, "refs/heads/main", baseOID, cleanRes, expStack); err == nil {
		t.Fatalf("expected expired receipt rejected")
	}
	// (e) Wrong trust epoch rejected.
	teEnv, teRec := signAdmissionForStack(t, pub, "refs/heads/main", baseOID, c1, t1, now, &exp, 1)
	teStack := append([]StackedTransition(nil), stack...)
	teStack[0].ReceiptEnvelope = teEnv
	teStack[0].Receipt = teRec
	if _, err := eng.PublishOrdered(ctx, "refs/heads/main", baseOID, cleanRes, teStack); err == nil {
		t.Fatalf("expected wrong trust_epoch receipt rejected")
	}
	// (f) Orphan commit (0 parents) rejected.
	orphanOID := runGit("commit-tree", t1, "-m", "orphan")
	orphanEnv, orphanRec := signAdmissionForStack(t, pub, "refs/heads/main", baseOID, orphanOID, t1, now, &exp, 2)
	orphanRes := append([]TransitionEvalResult(nil), cleanRes...)
	orphanRes[0].CandidateCommit = orphanOID
	orphanStack := append([]StackedTransition(nil), stack...)
	orphanStack[0].CandidateCommit = orphanOID
	orphanStack[0].ReceiptEnvelope = orphanEnv
	orphanStack[0].Receipt = orphanRec
	if _, err := eng.PublishOrdered(ctx, "refs/heads/main", baseOID, orphanRes, orphanStack); err == nil {
		t.Fatalf("expected orphan commit (0 parents) rejected in PublishOrdered")
	}
}
