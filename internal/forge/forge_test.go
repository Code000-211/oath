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
				"enforce_admins":                map[string]any{"enabled": true},
				"allow_force_pushes":            map[string]any{"enabled": false},
				"allow_deletions":               map[string]any{"enabled": false},
				"required_pull_request_reviews": map[string]any{"required_approving_review_count": 1},
				"restrictions": map[string]any{
					"users": []map[string]any{{"login": "oath-publisher"}},
					"teams": []map[string]any{},
					"apps":  []map[string]any{},
				},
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

	orgClient := &GitHubClient{BaseURL: orgSrv.URL, Owner: "acme", Repo: "core", PublisherActor: "oath-publisher"}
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
	var mergeCalled bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/app/branch_protections/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"branch_name":               "main",
				"block_on_outdated_branch":  protectedOutdated,
				"block_on_rejected_reviews": true,
				"dismiss_stale_approvals":   true,
				"enable_merge_whitelist":    true,
				"merge_whitelist_usernames": []string{"oath-bot"},
				"enable_push":               unrestrictedPush,
				"enable_push_whitelist":     false,
				"enable_force_push":         false,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/acme/app/pulls/7/merge":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["Do"] != "fast-forward-only" || body["head_commit_id"] != oidCand {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mergeCalled = true
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/app/pulls/7/commits":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"sha":     oidCand,
					"parents": []map[string]any{{"sha": oidBase}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/app/pulls/7":
			if mergeCalled {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number":           7,
					"state":            "closed",
					"merged":           true,
					"merge_commit_sha": mergeCommitSHA,
					"base":             map[string]any{"ref": "main", "sha": oidBase},
					"head":             map[string]any{"ref": "feat", "sha": oidCand},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 7,
				"state":  "open",
				"merged": false,
				"base":   map[string]any{"ref": "main", "sha": oidBase},
				"head":   map[string]any{"ref": "feat", "sha": oidCand},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/acme/app/branches/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":   "main",
				"commit": map[string]any{"id": mergeCommitSHA},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := &ForgejoClient{BaseURL: srv.URL, Owner: "acme", Repo: "app", Token: "ftok", PublisherUsername: "oath-bot"}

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

	mergeCalled = false
	mres, err := client.MergeFastForwardOnly(ctx, 7, oidBase, oidCand)
	if err != nil {
		t.Fatalf("MergeFastForwardOnly: %v", err)
	}
	if !mres.VerifiedExact || mres.MergeCommitSHA != oidCand {
		t.Fatalf("unexpected merge result: %+v", mres)
	}

	// Detect SHA rewrite fail-closed.
	mergeCalled = false
	mergeCommitSHA = "5555555555555555555555555555555555555555"
	if _, err := client.MergeFastForwardOnly(ctx, 7, oidBase, oidCand); err == nil {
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

func TestForgeP0P1Regressions(t *testing.T) {
	ctx := context.Background()
	zeroOID := strings.Repeat("0", 40)

	// P0-04: Case-colliding duplicate JSON keys and non-exact-case struct keys fail closed.
	var repo ghRepoResp
	if err := rejectDuplicateJSONAndDecode([]byte(`{"owner":{"type":"User","TYPE":"Organization"}}`), &repo); err == nil {
		t.Fatalf("P0-04: expected rejection of case-colliding owner type/TYPE")
	}
	var mpr forgejoPRResp
	if err := rejectDuplicateJSONAndDecode([]byte(`{"merged":false,"MERGED":true,"merge_commit_sha":"`+oidCand+`"}`), &mpr); err == nil {
		t.Fatalf("P0-04: expected rejection of case-colliding merged/MERGED")
	}
	var uresp ghUpdateRefsResp
	if err := rejectDuplicateJSONAndDecode([]byte(`{"data":{"updateRefs":{"refUpdates":[{"name":"refs/heads/main","target":{"oid":"bad","OID":"`+oidCand+`"}}]}}}`), &uresp); err == nil {
		t.Fatalf("P0-04: expected rejection of case-colliding oid/OID")
	}
	if err := rejectDuplicateJSONAndDecode([]byte(`{"MERGED":true}`), &mpr); err == nil {
		t.Fatalf("P0-04: expected rejection of non-exact-case struct key MERGED")
	}

	// P0-05 & P0-06: GitHub PublishUpdateRefs rejects zero OIDs, equal OIDs, and invalid LedgerRef.
	gh := &GitHubClient{BaseURL: "http://127.0.0.1:1", Owner: "acme", Repo: "core"}
	for _, tc := range []struct {
		name string
		req  UpdateRefsRequest
	}{
		{"zero-cand", UpdateRefsRequest{RepositoryNodeID: "R", TargetRef: "refs/heads/main", BaseOID: oidBase, CandOID: zeroOID}},
		{"equal-base-cand", UpdateRefsRequest{RepositoryNodeID: "R", TargetRef: "refs/heads/main", BaseOID: oidBase, CandOID: oidBase}},
		{"zero-ledger-next", UpdateRefsRequest{RepositoryNodeID: "R", TargetRef: "refs/heads/main", BaseOID: oidBase, CandOID: oidCand, LedgerRef: "refs/heads/_oath/ledger", LedgerPrevOID: oidLedgerOld, LedgerNextOID: zeroOID}},
		{"equal-ledger", UpdateRefsRequest{RepositoryNodeID: "R", TargetRef: "refs/heads/main", BaseOID: oidBase, CandOID: oidCand, LedgerRef: "refs/heads/_oath/ledger", LedgerPrevOID: oidLedgerOld, LedgerNextOID: oidLedgerOld}},
		{"ledger-refspec-injection", UpdateRefsRequest{RepositoryNodeID: "R", TargetRef: "refs/heads/main", BaseOID: oidBase, CandOID: oidCand, LedgerRef: "refs/heads/a:refs/heads/b", LedgerPrevOID: oidLedgerOld, LedgerNextOID: oidLedgerNew}},
		{"ledger-dotdot", UpdateRefsRequest{RepositoryNodeID: "R", TargetRef: "refs/heads/main", BaseOID: oidBase, CandOID: oidCand, LedgerRef: "refs/heads/foo..bar", LedgerPrevOID: oidLedgerOld, LedgerNextOID: oidLedgerNew}},
		{"ledger-lock", UpdateRefsRequest{RepositoryNodeID: "R", TargetRef: "refs/heads/main", BaseOID: oidBase, CandOID: oidCand, LedgerRef: "refs/heads/main.lock", LedgerPrevOID: oidLedgerOld, LedgerNextOID: oidLedgerNew}},
	} {
		if _, err := gh.PublishUpdateRefs(ctx, tc.req); err == nil {
			t.Fatalf("P0-05/P0-06: PublishUpdateRefs accepted %s", tc.name)
		}
	}

	// P1-04: Owner/Repo traversal and git check-ref-format checks.
	for _, bad := range [][2]string{{"", "r"}, {"o", ""}, {"..", "r"}, {"o", "."}, {"a/b", "r"}} {
		c := &GitHubClient{BaseURL: "http://127.0.0.1:1", Owner: bad[0], Repo: bad[1]}
		if _, err := c.ProbeRepoCapabilities(ctx, "refs/heads/main"); err == nil {
			t.Fatalf("P1-04: GitHub accepted invalid owner/repo %v", bad)
		}
		fj := &ForgejoClient{BaseURL: "http://127.0.0.1:1", Owner: bad[0], Repo: bad[1]}
		if _, err := fj.ProbeCapabilities(ctx, "refs/heads/main"); err == nil {
			t.Fatalf("P1-04: Forgejo accepted invalid owner/repo %v", bad)
		}
	}
	for _, badRef := range []string{"refs/heads/foo.lock", "refs/heads//main", "refs/heads/main/", "refs/heads/.hidden", "refs/heads/bad\x01name", "refs/heads/a:b"} {
		if err := validateProtectedRefName(badRef); err == nil {
			t.Fatalf("P1-04: validateProtectedRefName accepted %q", badRef)
		}
	}

	// P0-07 & P0-05 & P0-06 & P0-11: AtomicPushPublisher rejects zero OIDs, bad LedgerRef, non-commit objects, and non-FF ledger rewind.
	root := t.TempDir()
	bare := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "work")
	runGitCmd(t, root, "init", "--bare", "-b", "main", bare)
	runGitCmd(t, root, "init", "-b", "main", work)
	_ = os.WriteFile(filepath.Join(work, "a.txt"), []byte("1\n"), 0o644)
	runGitCmd(t, work, "add", "a.txt")
	runGitCmd(t, work, "commit", "-m", "B")
	base := runGitCmd(t, work, "rev-parse", "HEAD")
	treeB := runGitCmd(t, work, "rev-parse", base+"^{tree}")
	_ = os.WriteFile(filepath.Join(work, "a.txt"), []byte("2\n"), 0o644)
	runGitCmd(t, work, "add", "a.txt")
	runGitCmd(t, work, "commit", "-m", "C")
	cand := runGitCmd(t, work, "rev-parse", "HEAD")
	l0 := runGitCmd(t, work, "commit-tree", treeB, "-m", "L0")
	l1 := runGitCmd(t, work, "commit-tree", treeB, "-p", l0, "-m", "L1")
	runGitCmd(t, work, "push", bare, base+":refs/heads/main", l1+":refs/heads/_oath/ledger")

	pub := &AtomicPushPublisher{RepoDir: work, AllowFileProtocol: true}
	for _, tc := range []struct {
		name string
		req  AtomicPushRequest
	}{
		{"zero-cand", AtomicPushRequest{Remote: bare, TargetRef: "refs/heads/main", BaseOID: base, CandOID: zeroOID}},
		{"equal-base-cand", AtomicPushRequest{Remote: bare, TargetRef: "refs/heads/main", BaseOID: base, CandOID: base}},
		{"zero-ledger-next", AtomicPushRequest{Remote: bare, TargetRef: "refs/heads/main", BaseOID: base, CandOID: cand, LedgerRef: "refs/heads/_oath/ledger", LedgerPrevOID: l1, LedgerNextOID: zeroOID}},
		{"ledger-colon-inj", AtomicPushRequest{Remote: bare, TargetRef: "refs/heads/main", BaseOID: base, CandOID: cand, LedgerRef: "refs/heads/a:refs/heads/b", LedgerPrevOID: l1, LedgerNextOID: l1}},
		{"ledger-dotdot", AtomicPushRequest{Remote: bare, TargetRef: "refs/heads/main", BaseOID: base, CandOID: cand, LedgerRef: "refs/heads/foo..bar", LedgerPrevOID: l0, LedgerNextOID: l1}},
		{"cand-is-tree-not-commit", AtomicPushRequest{Remote: bare, TargetRef: "refs/heads/main", BaseOID: zeroOID, CandOID: treeB}},
		{"ledger-rewind-not-ff", AtomicPushRequest{Remote: bare, TargetRef: "refs/heads/main", BaseOID: base, CandOID: cand, LedgerRef: "refs/heads/_oath/ledger", LedgerPrevOID: l1, LedgerNextOID: l0}},
	} {
		if err := pub.PushAtomic(ctx, tc.req); err == nil {
			t.Fatalf("P0-05/06/07: PushAtomic accepted %s", tc.name)
		}
	}

	// P0-08: GitHub ProbeRepoCapabilities fails closed on HTTP 500, missing non_fast_forward/deletion, and missing restrictions.
	errOrgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/core":
			_ = json.NewEncoder(w).Encode(map[string]any{"owner": map[string]any{"login": "acme", "type": "Organization"}})
		case "/repos/acme/core/branches/main/protection":
			w.WriteHeader(http.StatusInternalServerError)
		case "/repos/acme/core/rules/branches/main":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"type": "merge_queue"}, map[string]any{"type": "pull_request"}})
		}
	}))
	defer errOrgSrv.Close()
	rep500, err := (&GitHubClient{BaseURL: errOrgSrv.URL, Owner: "acme", Repo: "core"}).ProbeRepoCapabilities(ctx, "refs/heads/main")
	if err != nil || rep500.RecommendedMode != oath.ModeObserve || len(rep500.Blockers) == 0 {
		t.Fatalf("P0-08: expected fail-closed ModeObserve with blockers on HTTP 500, got rep=%+v err=%v", rep500, err)
	}

	weakRulesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/core":
			_ = json.NewEncoder(w).Encode(map[string]any{"owner": map[string]any{"login": "acme", "type": "Organization"}})
		case "/repos/acme/core/branches/main/protection":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/acme/core/rules/branches/main":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"type": "merge_queue"}, map[string]any{"type": "pull_request"}})
		}
	}))
	defer weakRulesSrv.Close()
	repWeak, err := (&GitHubClient{BaseURL: weakRulesSrv.URL, Owner: "acme", Repo: "core"}).ProbeRepoCapabilities(ctx, "refs/heads/main")
	if err != nil || repWeak.RecommendedMode != oath.ModeObserve {
		t.Fatalf("P0-08: ruleset without non_fast_forward/deletion must NOT reach B2, got %+v err=%v", repWeak, err)
	}

	// P0-09: Stale-commit approval, pagination Link: rel="next", branch mismatch, closed PR, signer expiry.
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	var prBaseRef = "main"
	var prState = "open"
	var prSrv *httptest.Server
	prSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/core/pulls/9":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 9, "state": prState,
				"user": map[string]any{"login": "author"},
				"head": map[string]any{"sha": oidCand, "ref": "feat"},
				"base": map[string]any{"sha": oidBase, "ref": prBaseRef},
			})
		case "/repos/acme/core/pulls/9/reviews":
			if r.URL.Query().Get("page") == "2" {
				// Page 2 dismisses alice's approval!
				_ = json.NewEncoder(w).Encode([]any{
					map[string]any{"id": 2, "state": "DISMISSED", "commit_id": oidCand, "submitted_at": now.Add(time.Minute), "user": map[string]any{"login": "alice"}},
				})
				return
			}
			w.Header().Set("Link", `<`+prSrv.URL+`/repos/acme/core/pulls/9/reviews?per_page=100&page=2>; rel="next"`)
			_ = json.NewEncoder(w).Encode([]any{
				// alice approved on page 1, dismissed on page 2.
				map[string]any{"id": 1, "state": "APPROVED", "commit_id": oidCand, "submitted_at": now, "user": map[string]any{"login": "alice"}},
				// carol approved STALE commit oidBase (NOT oidCand).
				map[string]any{"id": 3, "state": "APPROVED", "commit_id": oidBase, "submitted_at": now, "user": map[string]any{"login": "carol"}},
				// dave's signer identity is expired!
				map[string]any{"id": 4, "state": "APPROVED", "commit_id": oidCand, "submitted_at": now, "user": map[string]any{"login": "dave"}},
			})
		}
	}))
	defer prSrv.Close()
	prClient := &GitHubClient{BaseURL: prSrv.URL, Owner: "acme", Repo: "core", Now: func() time.Time { return now }}
	expiredAt := now.Add(-time.Hour)
	signers := []oath.SignerIdentity{
		{Principal: "alice", Role: "maintainer"},
		{Principal: "carol", Role: "maintainer"},
		{Principal: "dave", Role: "maintainer", ValidBefore: &expiredAt},
	}
	snap, err := prClient.FetchPullRequestAssignments(ctx, 9, "refs/heads/main", signers)
	if err != nil {
		t.Fatalf("P0-09: paginated FetchPullRequestAssignments failed: %v", err)
	}
	for _, a := range snap.Assignments {
		if a.State == oath.AssignmentApproved {
			t.Fatalf("P0-09: actor %s must NOT be AssignmentApproved: %+v", a.Actor, a)
		}
	}
	// Branch mismatch fails closed.
	prBaseRef = "dev"
	if s, err := prClient.FetchPullRequestAssignments(ctx, 9, "refs/heads/main", signers); err == nil || s.AuthoritativeLookup {
		t.Fatalf("P0-09: expected branch mismatch failure, got snap=%+v err=%v", s, err)
	}
	prBaseRef = "main"
	// Closed PR fails closed.
	prState = "closed"
	if s, err := prClient.FetchPullRequestAssignments(ctx, 9, "refs/heads/main", signers); err == nil || s.AuthoritativeLookup {
		t.Fatalf("P0-09: expected closed PR failure, got snap=%+v err=%v", s, err)
	}

	// P0-10: Forgejo whitelist check & multi-commit PR rejection in MergeFastForwardOnly.
	fjSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repos/acme/app/branch_protections/main":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"branch_name":               "main",
				"block_on_outdated_branch":  true,
				"block_on_rejected_reviews": true,
				"dismiss_stale_approvals":   true,
				"enable_merge_whitelist":    true,
				"merge_whitelist_usernames": []string{"oath-bot"},
				"enable_push":               true,
				"enable_push_whitelist":     true,
				"push_whitelist_usernames":  []string{"oath-bot", "rogue-dev"},
			})
		case "/api/v1/repos/acme/app/pulls/12":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 12, "state": "open", "merged": false,
				"base": map[string]any{"ref": "main", "sha": oidBase},
				"head": map[string]any{"ref": "feat", "sha": oidCand},
			})
		case "/api/v1/repos/acme/app/pulls/12/commits":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "parents": []map[string]any{{"sha": oidBase}}},
				{"sha": oidCand, "parents": []map[string]any{{"sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}},
			})
		}
	}))
	defer fjSrv.Close()
	fj := &ForgejoClient{BaseURL: fjSrv.URL, Owner: "acme", Repo: "app", PublisherUsername: "oath-bot"}
	fjRep, err := fj.ProbeCapabilities(ctx, "refs/heads/main")
	if err != nil || fjRep.RecommendedMode != oath.ModeObserve {
		t.Fatalf("P0-10: Forgejo must reject non-publisher push whitelist user, got %+v err=%v", fjRep, err)
	}
	if _, err := fj.MergeFastForwardOnly(ctx, 12, oidBase, oidCand); err == nil {
		t.Fatalf("P0-10: MergeFastForwardOnly must reject multi-commit PR")
	}
}
