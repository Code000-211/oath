package forge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

const (
	oidBase      = "1111111111111111111111111111111111111111"
	oidCand      = "2222222222222222222222222222222222222222"
	oidLedgerOld = "3333333333333333333333333333333333333333"
	oidLedgerNew = "4444444444444444444444444444444444444444"
)

func TestGitHubProbeUserVsOrg(t *testing.T) {
	ctx := context.Background()

	// Case 1: Personal User repo -> honest B1 (no Merge Queue).
	userSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/alice/solo":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"node_id":            "R_user1",
				"owner":              map[string]any{"login": "alice", "type": "User"},
				"allow_merge_commit": true,
				"allow_squash_merge": true,
			})
		case "/repos/alice/solo/branches/main/protection":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/alice/solo/rules/branches/main":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"type": "merge_queue"}}) // ignored for User repos
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer userSrv.Close()

	userClient := &GitHubClient{BaseURL: userSrv.URL, Owner: "alice", Repo: "solo"}
	rep, err := userClient.ProbeRepoCapabilities(ctx, "refs/heads/main")
	if err != nil {
		t.Fatalf("ProbeRepoCapabilities(User): %v", err)
	}
	if rep.OwnerType != "User" || rep.HasMergeQueue || rep.RecommendedMode != oath.ModeObserve {
		t.Fatalf("personal User repo must report honest B1 without Merge Queue, got %+v", rep)
	}

	// Case 2: Org repo with merge queue, strict protection, and no SHA-rewriting merge paths -> B2.
	orgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/core":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"node_id":            "R_org1",
				"owner":              map[string]any{"login": "acme", "type": "Organization"},
				"allow_merge_commit": false,
				"allow_squash_merge": false,
				"allow_rebase_merge": false,
			})
		case "/repos/acme/core/branches/main/protection":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"enforce_admins":     map[string]any{"enabled": true},
				"allow_force_pushes": map[string]any{"enabled": false},
				"allow_deletions":    map[string]any{"enabled": false},
			})
		case "/repos/acme/core/rules/branches/main":
			_ = json.NewEncoder(w).Encode([]any{
				map[string]any{"type": "merge_queue"},
				map[string]any{"type": "non_fast_forward"},
				map[string]any{"type": "deletion"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer orgSrv.Close()

	orgClient := &GitHubClient{BaseURL: orgSrv.URL, Owner: "acme", Repo: "core"}
	orgRep, err := orgClient.ProbeRepoCapabilities(ctx, "refs/heads/main")
	if err != nil {
		t.Fatalf("ProbeRepoCapabilities(Org): %v", err)
	}
	if !orgRep.HasMergeQueue || orgRep.RecommendedMode != oath.ModeEnforced || len(orgRep.CompetingWritePaths) != 0 {
		t.Fatalf("locked-down Org repo with Merge Queue should qualify B2, got %+v", orgRep)
	}
}

func TestGitHubFetchPullRequestAssignmentsAndFailClosed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/core/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":     42,
				"state":      "open",
				"user":       map[string]any{"login": "bob"},
				"head":       map[string]any{"sha": oidCand, "ref": "feat"},
				"base":       map[string]any{"sha": oidBase, "ref": "main"},
				"updated_at": now,
			})
		case "/repos/acme/core/pulls/42/reviews":
			_ = json.NewEncoder(w).Encode([]any{
				// Self-approval by PR author must NOT become AssignmentApproved!
				map[string]any{
					"id":           10,
					"state":        "APPROVED",
					"commit_id":    oidCand,
					"submitted_at": now,
					"user":         map[string]any{"login": "bob"},
				},
				// Authorized maintainer approval -> AssignmentApproved.
				map[string]any{
					"id":           11,
					"state":        "APPROVED",
					"commit_id":    oidCand,
					"submitted_at": now.Add(time.Minute),
					"user":         map[string]any{"login": "alice"},
				},
			})
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	client := &GitHubClient{BaseURL: srv.URL, Owner: "acme", Repo: "core"}
	signers := []oath.SignerIdentity{
		{Principal: "alice", Role: "maintainer"},
		{Principal: "bob", Role: "maintainer"},
	}

	snap, err := client.FetchPullRequestAssignments(ctx, 42, "refs/heads/main", signers)
	if err != nil {
		t.Fatalf("FetchPullRequestAssignments: %v", err)
	}
	if !snap.AuthoritativeLookup || snap.AuthoritativeAbsent || len(snap.Assignments) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	byActor := map[string]oath.AssignmentState{}
	for _, a := range snap.Assignments {
		byActor[a.Actor] = a.State
	}
	if byActor["alice"] != oath.AssignmentApproved {
		t.Fatalf("expected alice approved, got %v", byActor["alice"])
	}
	if byActor["bob"] == oath.AssignmentApproved {
		t.Fatalf("PR author bob self-approval MUST NOT be approved")
	}

	// HTTP error must fail closed with AuthoritativeLookup=false.
	errSnap, err := client.FetchPullRequestAssignments(ctx, 999, "refs/heads/main", signers)
	if err == nil {
		t.Fatalf("expected error on HTTP 500")
	}
	if errSnap.AuthoritativeLookup {
		t.Fatalf("HTTP error must return AuthoritativeLookup=false")
	}
}

func TestGitHubPublishUpdateRefs(t *testing.T) {
	ctx := context.Background()

	var returnMismatch bool
	var returnGQLErr bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/core" {
			_ = json.NewEncoder(w).Encode(map[string]any{"node_id": "R_123"})
			return
		}
		if r.URL.Path != "/graphql" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if returnGQLErr {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"errors": []map[string]any{{"message": "Ref expectedOid mismatch"}},
			})
			return
		}
		candOut := oidCand
		if returnMismatch {
			candOut = "9999999999999999999999999999999999999999"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"updateRefs": map[string]any{
					"clientMutationId": "mut-1",
					"refUpdates": []map[string]any{
						{"name": "refs/heads/main", "target": map[string]any{"oid": candOut}},
						{"name": "refs/heads/_oath/ledger", "target": map[string]any{"oid": oidLedgerNew}},
					},
				},
			},
		})
	}))
	defer srv.Close()

	client := &GitHubClient{BaseURL: srv.URL, Owner: "acme", Repo: "core", Token: "tok"}

	res, err := client.PublishUpdateRefs(ctx, UpdateRefsRequest{
		TargetRef:     "refs/heads/main",
		BaseOID:       oidBase,
		CandOID:       oidCand,
		LedgerRef:     "refs/heads/_oath/ledger",
		LedgerPrevOID: oidLedgerOld,
		LedgerNextOID: oidLedgerNew,
	})
	if err != nil {
		t.Fatalf("PublishUpdateRefs: %v", err)
	}
	if !res.VerifiedExact || res.LandedOID != oidCand || res.LedgerLanded != oidLedgerNew {
		t.Fatalf("unexpected updateRefs result: %+v", res)
	}

	// Reject ledger outside refs/heads/.
	if _, err := client.PublishUpdateRefs(ctx, UpdateRefsRequest{
		TargetRef:     "refs/heads/main",
		BaseOID:       oidBase,
		CandOID:       oidCand,
		LedgerRef:     "refs/oath/unprotected",
		LedgerPrevOID: oidLedgerOld,
		LedgerNextOID: oidLedgerNew,
	}); err == nil {
		t.Fatalf("expected rejection of unprotected custom ref namespace")
	}

	// Fail closed on GraphQL error.
	returnGQLErr = true
	if _, err := client.PublishUpdateRefs(ctx, UpdateRefsRequest{
		RepositoryNodeID: "R_123",
		TargetRef:        "refs/heads/main",
		BaseOID:          oidBase,
		CandOID:          oidCand,
	}); err == nil {
		t.Fatalf("expected error on GraphQL errors")
	}
	returnGQLErr = false

	// Fail closed on returned OID mismatch.
	returnMismatch = true
	if _, err := client.PublishUpdateRefs(ctx, UpdateRefsRequest{
		RepositoryNodeID: "R_123",
		TargetRef:        "refs/heads/main",
		BaseOID:          oidBase,
		CandOID:          oidCand,
	}); err == nil {
		t.Fatalf("expected error on returned OID mismatch")
	}
}

func TestForgejoProbeAndFastForwardOnlyMerge(t *testing.T) {
	ctx := context.Background()

	var mergeCommitSHA = oidCand
	var protectedOutdated = true
	var unrestrictedPush = false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/app/branch_protections/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"branch_name":              "main",
				"block_on_outdated_branch": protectedOutdated,
				"enable_merge_whitelist":   true,
				"enable_push":              unrestrictedPush,
				"enable_push_whitelist":    false,
				"enable_force_push":        false,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/acme/app/pulls/7/merge":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["Do"] != "fast-forward-only" || body["head_commit_id"] != oidCand {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/app/pulls/7":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":           7,
				"merged":           true,
				"merge_commit_sha": mergeCommitSHA,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &ForgejoClient{BaseURL: srv.URL, Owner: "acme", Repo: "app", Token: "ftok"}

	rep, err := client.ProbeCapabilities(ctx, "refs/heads/main")
	if err != nil {
		t.Fatalf("Forgejo ProbeCapabilities: %v", err)
	}
	if rep.RecommendedMode != oath.ModeEnforced || len(rep.CompetingWritePaths) != 0 {
		t.Fatalf("expected B2 enforced for locked Forgejo branch, got %+v", rep)
	}

	unrestrictedPush = true
	repWarn, err := client.ProbeCapabilities(ctx, "refs/heads/main")
	if err != nil {
		t.Fatalf("Forgejo ProbeCapabilities(unrestricted): %v", err)
	}
	if repWarn.RecommendedMode != oath.ModeObserve || len(repWarn.CompetingWritePaths) == 0 {
		t.Fatalf("expected honest B1 warning when unrestricted direct push enabled, got %+v", repWarn)
	}

	mres, err := client.MergeFastForwardOnly(ctx, 7, oidCand)
	if err != nil {
		t.Fatalf("MergeFastForwardOnly: %v", err)
	}
	if !mres.VerifiedExact || mres.MergeCommitSHA != oidCand {
		t.Fatalf("unexpected merge result: %+v", mres)
	}

	// Detect SHA rewrite fail-closed.
	mergeCommitSHA = "5555555555555555555555555555555555555555"
	if _, err := client.MergeFastForwardOnly(ctx, 7, oidCand); err == nil {
		t.Fatalf("expected error when merge_commit_sha differs from expectedHeadOID")
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Forge Test",
		"GIT_AUTHOR_EMAIL=test@oath.dev",
		"GIT_COMMITTER_NAME=Forge Test",
		"GIT_COMMITTER_EMAIL=test@oath.dev",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestAtomicPushPublisherAgainstBareRepo(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	bare := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	rival := filepath.Join(root, "rival")

	runGitCmd(t, root, "init", "--bare", "-b", "main", bare)
	runGitCmd(t, root, "init", "-b", "main", work)
	runGitCmd(t, work, "remote", "add", "origin", bare)

	// Commit B and initial ledger L0, push both.
	if err := os.WriteFile(filepath.Join(work, "app.go"), []byte("package main\n// B\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, work, "add", "app.go")
	runGitCmd(t, work, "commit", "-m", "B")
	baseOID := runGitCmd(t, work, "rev-parse", "HEAD")

	// Create orphan ledger commit L0.
	treeB := runGitCmd(t, work, "rev-parse", baseOID+"^{tree}")
	l0OID := runGitCmd(t, work, "commit-tree", treeB, "-m", "L0")
	runGitCmd(t, work, "push", "origin", baseOID+":refs/heads/main", l0OID+":refs/heads/_oath/ledger")

	// Create candidate C (sole parent B) and L1 (parent L0).
	if err := os.WriteFile(filepath.Join(work, "app.go"), []byte("package main\n// C\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, work, "add", "app.go")
	runGitCmd(t, work, "commit", "-m", "C")
	candOID := runGitCmd(t, work, "rev-parse", "HEAD")
	treeC := runGitCmd(t, work, "rev-parse", candOID+"^{tree}")
	l1OID := runGitCmd(t, work, "commit-tree", treeC, "-p", l0OID, "-m", "L1")

	pub := &AtomicPushPublisher{
		RepoDir:           work,
		AllowFileProtocol: true,
	}

	// (1) Stale lease on ledger MUST abort BOTH refs atomically (zero partial update!).
	wrongLease := strings.Repeat("a", 40)
	err := pub.PushAtomic(ctx, AtomicPushRequest{
		Remote:        bare,
		TargetRef:     "refs/heads/main",
		BaseOID:       baseOID,
		CandOID:       candOID,
		LedgerRef:     "refs/heads/_oath/ledger",
		LedgerPrevOID: wrongLease,
		LedgerNextOID: l1OID,
	})
	if err == nil {
		t.Fatalf("expected atomic push failure on stale ledger lease")
	}
	if got := runGitCmd(t, bare, "rev-parse", "refs/heads/main"); got != baseOID {
		t.Fatalf("ATOMICITY VIOLATION: main updated to %s despite stale ledger lease (want %s)", got, baseOID)
	}
	if got := runGitCmd(t, bare, "rev-parse", "refs/heads/_oath/ledger"); got != l0OID {
		t.Fatalf("ledger unexpectedly mutated to %s", got)
	}

	// (2) Valid atomic B -> C and L0 -> L1 succeeds.
	if err := pub.PushAtomic(ctx, AtomicPushRequest{
		Remote:        bare,
		TargetRef:     "refs/heads/main",
		BaseOID:       baseOID,
		CandOID:       candOID,
		LedgerRef:     "refs/heads/_oath/ledger",
		LedgerPrevOID: l0OID,
		LedgerNextOID: l1OID,
	}); err != nil {
		t.Fatalf("valid atomic push failed: %v", err)
	}
	if got := runGitCmd(t, bare, "rev-parse", "refs/heads/main"); got != candOID {
		t.Fatalf("main=%s, want %s", got, candOID)
	}
	if got := runGitCmd(t, bare, "rev-parse", "refs/heads/_oath/ledger"); got != l1OID {
		t.Fatalf("ledger=%s, want %s", got, l1OID)
	}

	// (3) Competing direct push advances main; publisher's stale lease fails cleanly without partial ledger update!
	runGitCmd(t, root, "clone", bare, rival)
	if err := os.WriteFile(filepath.Join(rival, "app.go"), []byte("package main\n// RIVAL\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, rival, "add", "app.go")
	runGitCmd(t, rival, "commit", "-m", "RIVAL")
	rivalOID := runGitCmd(t, rival, "rev-parse", "HEAD")
	runGitCmd(t, rival, "push", "origin", "HEAD:refs/heads/main")

	if err := os.WriteFile(filepath.Join(work, "app.go"), []byte("package main\n// D\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, work, "add", "app.go")
	runGitCmd(t, work, "commit", "-m", "D")
	dOID := runGitCmd(t, work, "rev-parse", "HEAD")
	l2OID := runGitCmd(t, work, "commit-tree", treeC, "-p", l1OID, "-m", "L2")

	if err := pub.PushAtomic(ctx, AtomicPushRequest{
		Remote:        bare,
		TargetRef:     "refs/heads/main",
		BaseOID:       candOID, // stale! remote is now rivalOID
		CandOID:       dOID,
		LedgerRef:     "refs/heads/_oath/ledger",
		LedgerPrevOID: l1OID,
		LedgerNextOID: l2OID,
	}); err == nil {
		t.Fatalf("expected atomic push failure after competing direct push")
	}
	if got := runGitCmd(t, bare, "rev-parse", "refs/heads/main"); got != rivalOID {
		t.Fatalf("main=%s, want rivalOID=%s", got, rivalOID)
	}
	if got := runGitCmd(t, bare, "rev-parse", "refs/heads/_oath/ledger"); got != l1OID {
		t.Fatalf("ATOMICITY VIOLATION: ledger mutated to %s despite competing push on main", got)
	}
}
