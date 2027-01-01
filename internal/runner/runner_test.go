package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/adapter/gotest"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func TestBuildMinimalEnv_DefaultsAndDigest(t *testing.T) {
	env1, dig1, err := BuildMinimalEnv(map[string]string{"FOO": "1", "BAR": "2"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	env2, dig2, err := BuildMinimalEnv(map[string]string{"BAR": "2", "FOO": "1"}, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if dig1 != dig2 || strings.Join(env1, ",") != strings.Join(env2, ",") {
		t.Fatalf("env build must be deterministic: %v vs %v", env1, env2)
	}

	envMap := make(map[string]string)
	for _, kv := range env1 {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			t.Fatalf("invalid env entry %q", kv)
		}
		envMap[k] = v
	}
	if envMap["GOTOOLCHAIN"] != "local" {
		t.Fatalf("expected GOTOOLCHAIN=local, got %q", envMap["GOTOOLCHAIN"])
	}
	if envMap["PATH"] == "" || !filepath.IsAbs(strings.Split(envMap["PATH"], string(os.PathListSeparator))[0]) {
		t.Fatalf("expected absolute immutable PATH, got %q", envMap["PATH"])
	}
}

func TestBuildMinimalEnv_BlocksDangerousOverrides(t *testing.T) {
	blocked := []string{
		"LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES",
		"NODE_OPTIONS", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONOPTIMIZE",
		"PYTEST_ADDOPTS", "PYTEST_PLUGINS", "GOFLAGS", "GOEXPERIMENT",
		"CC", "CXX", "CGO_CFLAGS", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
		"RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "NEXTEST_PROFILE",
		"CTEST_ARGS", "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
		"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
		"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
	}

	for _, k := range blocked {
		if !IsBlockedEnvVar(k) {
			t.Fatalf("expected %s to be marked blocked", k)
		}
		if _, _, err := BuildMinimalEnv(nil, map[string]string{k: "evil"}); err == nil {
			t.Fatalf("expected override of %s to be rejected", k)
		}
	}

	// Explicitly audited & allowlisted value is accepted; mismatched override is rejected.
	if _, _, err := BuildMinimalEnv(map[string]string{"CC": "/usr/bin/clang"}, nil); err != nil {
		t.Fatalf("expected audited CC to pass: %v", err)
	}
	if _, _, err := BuildMinimalEnv(map[string]string{"CC": "/usr/bin/clang"}, map[string]string{"CC": "/tmp/evil"}); err == nil {
		t.Fatalf("expected mismatched override of audited CC to fail")
	}

	// Relative PATH rejected.
	if _, _, err := BuildMinimalEnv(map[string]string{"PATH": "./bin:/usr/bin"}, nil); err == nil {
		t.Fatalf("expected relative PATH to be rejected")
	}
}

func TestValidateCacheConfig(t *testing.T) {
	// Valid Tier 2 partitioned cache.
	if err := ValidateCacheConfig(oath.Tier2, "ci-prod", "/var/cache/oath/tier2/ci-prod", true, false); err != nil {
		t.Fatalf("expected valid Tier2 cache, got: %v", err)
	}

	// Reject relative path.
	if err := ValidateCacheConfig(oath.Tier2, "ci-prod", "relative/tier2/ci-prod", true, false); err == nil {
		t.Fatalf("expected relative cache path rejection")
	}

	// Reject cross-tier sharing.
	if err := ValidateCacheConfig(oath.Tier3, "ci-prod", "/var/cache/oath/tier2/ci-prod", true, false); err == nil {
		t.Fatalf("expected cross-tier cache path rejection")
	}

	// Reject missing trust domain partition.
	if err := ValidateCacheConfig(oath.Tier2, "ci-prod", "/var/cache/oath/tier2/other-domain", true, false); err == nil {
		t.Fatalf("expected missing trust-domain partition rejection")
	}

	// Reject local user cache path in CI.
	if err := ValidateCacheConfig(oath.Tier2, "ci-prod", "/home/alice/.cache/tier2/ci-prod", true, false); err == nil {
		t.Fatalf("expected local user cache rejection in CI")
	}

	// Tier 3 rejects writable non-empty cache directory, allows empty or read-only base.
	root := t.TempDir()
	t3Dir := filepath.Join(root, "tier3", "heldout")
	if err := os.MkdirAll(t3Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCacheConfig(oath.Tier3, "heldout", t3Dir, true, false); err != nil {
		t.Fatalf("expected empty Tier3 dir to pass: %v", err)
	}
	marker := filepath.Join(t3Dir, "artifact")
	if err := os.WriteFile(marker, []byte("warm"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCacheConfig(oath.Tier3, "heldout", t3Dir, true, false); err == nil {
		t.Fatalf("expected writable non-empty Tier3 dir to be rejected")
	}
	if err := ValidateCacheConfig(oath.Tier2, "heldout", filepath.Join(root, "tier2", "heldout"), true, true); err != nil {
		t.Fatalf("expected non-existent noCache dir to pass: %v", err)
	}

	// Registry rejects overlapping directories across trust domains.
	reg := NewCachePartitionRegistry()
	if err := reg.Register(oath.Tier2, "domA", "/var/cache/oath/tier2/domA", true, false); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(oath.Tier2, "domB", "/var/cache/oath/tier2/domA", true, false); err == nil {
		t.Fatalf("expected overlapping cache dir rejection")
	}
}

func TestQualifyOracle(t *testing.T) {
	// Valid discriminating oracle.
	st, rc, err := QualifyOracle(oath.OracleControl{
		OracleID:             "sort-check",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "lost_duplicate",
		ExpectedFailReason:   "lost_duplicate",
		PremisesSatisfiable:  true,
	})
	if err != nil || st != oath.StatusEligible || rc != oath.ReasonOK {
		t.Fatalf("expected eligible/ok, got %s/%s (%v)", st, rc, err)
	}

	// Both passing -> rejected.
	st, rc, err = QualifyOracle(oath.OracleControl{
		OracleID:            "weak",
		GoodWitnessPassed:   true,
		BadVariantPassed:    true,
		PremisesSatisfiable: true,
	})
	if err == nil || st != oath.StatusFailed || rc != oath.ReasonOracleNotQualified {
		t.Fatalf("expected failed/oracle_not_qualified, got %s/%s (%v)", st, rc, err)
	}

	// Both failing -> inconclusive.
	st, rc, err = QualifyOracle(oath.OracleControl{
		OracleID:            "broken",
		GoodWitnessPassed:   false,
		BadVariantPassed:    false,
		PremisesSatisfiable: true,
	})
	if err == nil || st != oath.StatusInconclusive || rc != oath.ReasonOracleNotQualified {
		t.Fatalf("expected inconclusive/oracle_not_qualified, got %s/%s (%v)", st, rc, err)
	}

	// Crash -> inconclusive.
	st, rc, err = QualifyOracle(oath.OracleControl{
		OracleID:            "crash",
		GoodWitnessPassed:   true,
		BadVariantError:     "exit status 2",
		PremisesSatisfiable: true,
	})
	if err == nil || st != oath.StatusInconclusive {
		t.Fatalf("expected inconclusive on crash, got %s/%s (%v)", st, rc, err)
	}

	// Wrong fail reason -> rejected.
	st, rc, err = QualifyOracle(oath.OracleControl{
		OracleID:             "wrong-reason",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "panic",
		ExpectedFailReason:   "lost_duplicate",
		PremisesSatisfiable:  true,
	})
	if err == nil || st != oath.StatusFailed || rc != oath.ReasonOracleNotQualified {
		t.Fatalf("expected failed on wrong reason, got %s/%s (%v)", st, rc, err)
	}

	// Unsatisfiable premises without EmptyDomainApproved -> rejected (R03).
	st, rc, err = QualifyOracle(oath.OracleControl{
		OracleID:             "vacuous",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "bad",
		ExpectedFailReason:   "bad",
		PremisesSatisfiable:  false,
	})
	if err == nil || st != oath.StatusFailed || rc != oath.ReasonOracleNotQualified {
		t.Fatalf("expected failed on vacuous premises, got %s/%s (%v)", st, rc, err)
	}

	// Held-out exposed to agent -> rejected (R03).
	st, rc, err = QualifyOracle(oath.OracleControl{
		OracleID:             "leaked",
		GoodWitnessPassed:    true,
		BadVariantPassed:     false,
		BadVariantFailReason: "bad",
		ExpectedFailReason:   "bad",
		PremisesSatisfiable:  true,
		IsHeldOut:            true,
		ExposedToAgent:       true,
	})
	if err == nil || st != oath.StatusFailed || rc != oath.ReasonOracleNotQualified {
		t.Fatalf("expected failed on exposed held-out oracle, got %s/%s (%v)", st, rc, err)
	}
}

func TestGroupScheduler_LifecycleAndInvariants(t *testing.T) {
	sched := NewGroupScheduler(1, 3)
	key := GroupKey{
		ProjectID:            "proj",
		EffectiveInputDigest: "sha256:eff1",
		Profile:              "go",
		Purpose:              "ci",
		Group:                "g1",
	}

	// Plan before dispatch; duplicate dispatch observes registered run.
	assigned, dup, err := sched.Plan(key, "run-1", "worker-a")
	if err != nil || dup || assigned != "run-1" {
		t.Fatalf("unexpected plan result: %s %v %v", assigned, dup, err)
	}
	assigned2, dup2, err := sched.Plan(key, "run-2", "worker-b")
	if err != nil || !dup2 || assigned2 != "run-1" {
		t.Fatalf("duplicate plan should return run-1: %s %v %v", assigned2, dup2, err)
	}

	// Byte-identical redelivery is idempotent.
	isDup, err := sched.RecordEvent(key, "run-1", "evt-1", "pkg/TestA", oath.CasePass, []byte(`{"ok":true}`))
	if err != nil || isDup {
		t.Fatalf("first event failed: %v %v", isDup, err)
	}
	isDup, err = sched.RecordEvent(key, "run-1", "evt-1", "pkg/TestA", oath.CasePass, []byte(`{"ok":true}`))
	if err != nil || isDup {
		t.Fatalf("identical redelivery must be idempotent: %v %v", isDup, err)
	}

	// Distinct terminal event for same case flagged as duplicate.
	isDup, err = sched.RecordEvent(key, "run-1", "evt-2", "pkg/TestA", oath.CasePass, []byte(`{"ok":true,"n":2}`))
	if err == nil || !isDup {
		t.Fatalf("distinct terminal event must be flagged duplicate: %v %v", isDup, err)
	}

	// Transient infra fault -> retry whole group within budget; late worker rejected.
	if err := sched.CompleteAttempt(key, "run-1", &oath.RunResult{
		RunID:            "run-1",
		InfraFault:       true,
		InfraFaultReason: "runner evicted",
		ExecutionError:   oath.SomeExecutionError(oath.ReasonInfraFault),
		DomainVerdict:    oath.VerdictUnknown,
	}); err != nil {
		t.Fatalf("complete infra fail: %v", err)
	}
	if err := sched.RetryInfraFault(key, "run-1", "run-2", "worker-b"); err != nil {
		t.Fatalf("retry infra fail: %v", err)
	}

	// Superseded run-1 gains zero authority.
	if _, err := sched.RecordEvent(key, "run-1", "evt-late", "pkg/TestB", oath.CasePass, []byte(`{}`)); err == nil {
		t.Fatalf("expected superseded worker rejection")
	}
	if err := sched.CompleteAttempt(key, "run-1", &oath.RunResult{
		RunID:          "run-1",
		DomainVerdict:  oath.VerdictPass,
		ExecutionError: oath.NullExecutionError(),
	}); err == nil {
		t.Fatalf("expected late superseded worker CompleteAttempt rejection")
	}

	// Genuine domain failure persists across identical effective inputs (even new runID/shard).
	if err := sched.CompleteAttempt(key, "run-2", &oath.RunResult{
		RunID:          "run-2",
		DomainVerdict:  oath.VerdictFail,
		ExecutionError: oath.NullExecutionError(),
	}); err != nil {
		t.Fatalf("complete domain fail: %v", err)
	}
	if err := sched.RetryInfraFault(key, "run-2", "run-3", "worker-c"); err == nil {
		t.Fatalf("must not retry genuine domain failure")
	}
	reshardedKey := key
	reshardedKey.Group = "g1-resharded"
	if _, _, err := sched.Plan(reshardedKey, "run-99", "worker-z"); err == nil {
		t.Fatalf("genuine domain failure must persist across identical effective inputs")
	}
}

func TestGroupScheduler_AuthoritativeContradictionBothOrders(t *testing.T) {
	for _, first := range []oath.DomainVerdict{oath.VerdictPass, oath.VerdictFail} {
		second := oath.VerdictFail
		if first == oath.VerdictFail {
			second = oath.VerdictPass
		}
		sched := NewGroupScheduler(1, 4)
		key := GroupKey{
			ProjectID:            "proj",
			EffectiveInputDigest: "sha256:conflict",
			Profile:              "go",
			Purpose:              "ci",
			Group:                "g1",
		}
		if _, _, err := sched.Plan(key, "run-1", "w1"); err != nil {
			t.Fatal(err)
		}
		if err := sched.RecordAuthoritativeOutcome(key, "run-1", first, map[string]oath.CaseOutcomeStatus{"p/T": oath.CaseOutcomeStatus(first)}); err != nil {
			t.Fatalf("first authoritative verdict failed: %v", err)
		}
		err := sched.RecordAuthoritativeOutcome(key, "run-1", second, map[string]oath.CaseOutcomeStatus{"p/T": oath.CaseOutcomeStatus(second)})
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
			t.Fatalf("expected authoritative_conflict for (%s -> %s), got %v", first, second, err)
		}
		frozen, reason := sched.IsFrozen(key)
		if !frozen || reason != oath.ReasonAuthoritativeConflict {
			t.Fatalf("expected frozen with authoritative_conflict, got %v %q", frozen, reason)
		}
	}
}

func TestSupervisor_RunGoTestReal_PassAndFailAndTruncation(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/sup\n\ngo 1.27.5\n",
		"sup_test.go": `package sup

import (
	"strings"
	"testing"
)

func TestPass(t *testing.T) {
	t.Run("leaf", func(t *testing.T) {})
}

func TestFail(t *testing.T) {
	t.Fatal("boom")
}

func TestNoisy(t *testing.T) {
	t.Log(strings.Repeat("x", 8192))
}
`,
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sup := NewSupervisor(gotest.NewAdapter())

	// Isolated partitioned build cache for sub-checks 2 & 3 so 4-core full-suite
	// runs do not suffer spurious cold-compile timeouts while sub-check 1 still
	// exercises NoCache=true cold compilation (all 3 enforce -count=1 fresh tests).
	warmCacheDir := filepath.Join(t.TempDir(), "cache", "tier1", "runner-test", "gocache")
	if err := os.MkdirAll(warmCacheDir, 0o700); err != nil {
		t.Fatalf("mkdir warmCacheDir: %v", err)
	}

	// 1. Clean pass with real go test -json -count=1 (cold NoCache=true).
	passRes, err := sup.RunGoTest(context.Background(), oath.RunSpec{
		ProjectID:     "p",
		RunID:         "r-pass",
		WorkDir:       dir,
		Args:          []string{"-run", "^TestPass$"},
		Platform:      "linux/amd64",
		Profile:       "go",
		Purpose:       "ci",
		Group:         "g1",
		TrustDomain:   "ci",
		IsolationTier: oath.Tier2,
		NoCache:       true,
		Timeout:       90 * time.Second,
		ExpectedScope: []string{"example.com/sup/TestPass/leaf"},
		ClaimMappings: map[string][]string{"example.com/sup/TestPass/leaf": {"CLM-1"}},
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("unexpected RunGoTest error: %v", err)
	}
	if passRes.DomainVerdict != oath.VerdictPass {
		t.Fatalf("expected VerdictPass, got %s (err=%v, stdout=%s)", passRes.DomainVerdict, passRes.ExecutionError, string(passRes.RawStdout))
	}
	if !passRes.ExecutionError.IsExplicitNull() {
		t.Fatalf("expected explicit null execution_error on clean pass")
	}
	if passRes.EnvironmentDigest == "" || passRes.InvocationDigest == "" || passRes.CommandDigest == "" {
		t.Fatalf("expected all three digests populated")
	}
	if len(passRes.CaseClaimLinks) != 1 || !passRes.CaseClaimLinks[0].Satisfied {
		t.Fatalf("expected satisfied claim link, got %+v", passRes.CaseClaimLinks)
	}

	// 2. Domain failure has explicit null execution_error and VerdictFail.
	failRes, err := sup.RunGoTest(context.Background(), oath.RunSpec{
		ProjectID:     "p",
		RunID:         "r-fail",
		WorkDir:       dir,
		Args:          []string{"-run", "^TestFail$"},
		Platform:      "linux/amd64",
		TrustDomain:   "runner-test",
		IsolationTier: oath.Tier1,
		BuildCacheDir: warmCacheDir,
		NoCache:       false,
		Timeout:       90 * time.Second,
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("unexpected RunGoTest error on domain fail: %v", err)
	}
	if failRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("expected VerdictFail, got %s", failRes.DomainVerdict)
	}
	if !failRes.ExecutionError.IsExplicitNull() {
		t.Fatalf("expected explicit null execution_error on clean domain failure")
	}

	// 3. Output truncation marks StreamTruncated and ExecutionError=stream_truncated.
	truncRes, err := sup.RunGoTest(context.Background(), oath.RunSpec{
		ProjectID:      "p",
		RunID:          "r-trunc",
		WorkDir:        dir,
		Args:           []string{"-v", "-run", "^TestNoisy$"},
		Platform:       "linux/amd64",
		TrustDomain:    "runner-test",
		IsolationTier:  oath.Tier1,
		BuildCacheDir:  warmCacheDir,
		NoCache:        false,
		Timeout:        90 * time.Second,
		MaxOutputBytes: 256,
	}, []string{"./..."})
	if err != nil {
		t.Fatalf("unexpected RunGoTest error on truncation: %v", err)
	}
	if !truncRes.StreamTruncated || truncRes.StreamClosedCleanly {
		t.Fatalf("expected StreamTruncated=true and StreamClosedCleanly=false")
	}
	if truncRes.ExecutionError.Value == nil || *truncRes.ExecutionError.Value != oath.ReasonStreamTruncated {
		t.Fatalf("expected execution_error=stream_truncated, got %+v", truncRes.ExecutionError)
	}
	if truncRes.DomainVerdict != oath.VerdictUnknown {
		t.Fatalf("truncated stream must never pass: got %s", truncRes.DomainVerdict)
	}
}

func TestSupervisor_ParseExternalGoTestStream(t *testing.T) {
	sup := NewSupervisor(gotest.NewAdapter())
	stream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestOK"}`,
		`{"Action":"pass","Package":"example.com/p","Test":"TestOK","Elapsed":0.01}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.02}`,
	}, "\n") + "\n"

	// Candidate-only self-report (ExternalSupervisor == false) MUST be rejected.
	res, err := sup.ParseExternalGoTestStream(strings.NewReader(stream), oath.RunSpec{
		RunID:          "ext-1",
		Platform:       "linux/amd64",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: false},
	})
	if err == nil {
		t.Fatalf("expected rejection when ExternalSupervisor is false")
	}
	if res.ExecutionError.Value == nil || *res.ExecutionError.Value != oath.ReasonMissingIndependentObserver {
		t.Fatalf("expected missing_independent_observer, got %+v", res.ExecutionError)
	}

	// Independent external supervisor attestation accepted.
	res2, err := sup.ParseExternalGoTestStream(strings.NewReader(stream), oath.RunSpec{
		RunID:          "ext-2",
		Platform:       "linux/amd64",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res2.DomainVerdict != oath.VerdictPass || !res2.ExecutionError.IsExplicitNull() {
		t.Fatalf("expected VerdictPass with null execution_error, got %s %+v", res2.DomainVerdict, res2.ExecutionError)
	}
}

func TestBuildMinimalEnv_StrictAllowlistAndCaseCollisions(t *testing.T) {
	// Newly added blocked vars (P0-11) must all be recognized and rejected in overrides.
	extraBlocked := []string{
		"GOENV", "GOWORK", "GOCACHE", "GOMODCACHE", "GOPATH", "GOROOT", "GOBIN",
		"GOPROXY", "GONOSUMDB", "GOSUMDB", "GOINSECURE", "CGO_ENABLED", "CGO_LDFLAGS",
		"CGO_CPPFLAGS", "CGO_CXXFLAGS", "GOOS", "GOARCH", "GOTMPDIR",
		"GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL",
		"GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND", "GIT_TEMPLATE_DIR", "GIT_DIR", "GIT_WORK_TREE",
		"BASH_ENV", "ENV", "IFS", "LD_CONFIG", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
		"JAVA_TOOL_OPTIONS", "PERL5OPT", "RUBYOPT",
	}
	for _, k := range extraBlocked {
		if !IsBlockedEnvVar(k) {
			t.Fatalf("expected %s to be blocked", k)
		}
		if _, _, err := BuildMinimalEnv(nil, map[string]string{k: "evil"}); err == nil {
			t.Fatalf("expected override of %s to be rejected", k)
		}
	}

	// True allowlist: ANY override key absent from allowed is rejected (even benign keys).
	if _, _, err := BuildMinimalEnv(map[string]string{"FOO": "1"}, map[string]string{"UNALLOWLISTED": "1"}); err == nil {
		t.Fatalf("expected unallowlisted override key to be rejected")
	}
	// Changing an allowlisted benign value via override is rejected.
	if _, _, err := BuildMinimalEnv(map[string]string{"FOO": "1"}, map[string]string{"FOO": "2"}); err == nil {
		t.Fatalf("expected mismatched override of allowlisted FOO to be rejected")
	}
	// Identical allowlisted override is accepted.
	if _, _, err := BuildMinimalEnv(map[string]string{"FOO": "1"}, map[string]string{"FOO": "1"}); err != nil {
		t.Fatalf("expected identical allowlisted override to pass: %v", err)
	}

	// Default immutable PATH cannot be replaced when PATH is not explicitly allowlisted.
	if _, _, err := BuildMinimalEnv(nil, map[string]string{"PATH": "/tmp/attacker/bin"}); err == nil {
		t.Fatalf("expected override of default immutable PATH to be rejected")
	}
	// Allowlisted PATH cannot be changed to a different value.
	if _, _, err := BuildMinimalEnv(map[string]string{"PATH": "/usr/local/go/bin:/usr/bin"}, map[string]string{"PATH": "/tmp/attacker/bin"}); err == nil {
		t.Fatalf("expected override changing allowlisted PATH to be rejected")
	}

	// Case-insensitive collisions rejected in allowed, overrides, and across maps.
	if _, _, err := BuildMinimalEnv(map[string]string{"PATH": "/usr/bin", "path": "/tmp/bad"}, nil); err == nil {
		t.Fatalf("expected case-insensitive PATH collision in allowed to be rejected")
	}
	if _, _, err := BuildMinimalEnv(map[string]string{"FOO": "1", "foo": "2"}, nil); err == nil {
		t.Fatalf("expected case-insensitive FOO collision in allowed to be rejected")
	}
	if _, _, err := BuildMinimalEnv(map[string]string{"FOO": "1"}, map[string]string{"FOO": "1", "foo": "1"}); err == nil {
		t.Fatalf("expected case-insensitive collision in overrides to be rejected")
	}
	if _, _, err := BuildMinimalEnv(map[string]string{"PATH": "/usr/bin"}, map[string]string{"path": "/usr/bin"}); err == nil {
		t.Fatalf("expected case-insensitive PATH collision between allowed and overrides to be rejected")
	}
	if _, _, err := BuildMinimalEnv(nil, map[string]string{"gotoolchain": "auto"}); err == nil {
		t.Fatalf("expected lowercase gotoolchain override to be rejected")
	}
	if _, _, err := BuildMinimalEnv(map[string]string{"gotoolchain": "local"}, nil); err != nil {
		t.Fatalf("expected lowercase gotoolchain=local allowed cleanly without collision: %v", err)
	}
}

func TestValidateCacheConfig_SymlinkPermissionsAndTier3Tree(t *testing.T) {
	root := t.TempDir()

	// 1. Symlink crossing tier boundary (even with non-existent trailing leaf!) rejected.
	realTier0 := filepath.Join(root, "tier0", "shared")
	if err := os.MkdirAll(realTier0, 0o755); err != nil {
		t.Fatal(err)
	}
	linkParent := filepath.Join(root, "tier2")
	if err := os.MkdirAll(linkParent, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDomA := filepath.Join(linkParent, "domA")
	if err := os.Symlink(realTier0, linkDomA); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCacheConfig(oath.Tier2, "domA", linkDomA, true, false); err == nil {
		t.Fatalf("expected symlink escaping tier2 -> tier0 to be rejected")
	}
	if err := ValidateCacheConfig(oath.Tier2, "domA", filepath.Join(linkDomA, "newchild"), true, false); err == nil {
		t.Fatalf("expected child under symlink escaping tier2 -> tier0 to be rejected")
	}

	// 2. Dangling symlink rejected.
	dangling := filepath.Join(linkParent, "dangling")
	if err := os.Symlink(filepath.Join(root, "nonexistent"), dangling); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCacheConfig(oath.Tier2, "dangling", dangling, true, false); err == nil {
		t.Fatalf("expected dangling symlink to be rejected")
	}

	// 3. Group-writable (0o775) and world-writable (0o777) cache dirs rejected.
	for _, perm := range []os.FileMode{0o775, 0o777} {
		dir := filepath.Join(root, "tier2", "perm-"+perm.String())
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, perm); err != nil {
			t.Fatal(err)
		}
		if err := ValidateCacheConfig(oath.Tier2, filepath.Base(dir), dir, true, false); err == nil {
			t.Fatalf("expected insecure cache dir mode %04o to be rejected", perm)
		}
	}

	// 4. Tier 3 non-empty immutable base: writable subdir/file or symlink inside MUST be rejected.
	t3Root := filepath.Join(root, "tier3", "immut")
	subDir := filepath.Join(t3Root, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	subFile := filepath.Join(subDir, "item")
	if err := os.WriteFile(subFile, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(t3Root, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(t3Root, 0o755)
		_ = os.Chmod(subDir, 0o755)
		_ = os.Chmod(subFile, 0o644)
	})
	if err := ValidateCacheConfig(oath.Tier3, "immut", t3Root, true, false); err == nil {
		t.Fatalf("expected Tier 3 cache with writable subdir/file to be rejected")
	}

	// Make entire tree read-only -> accepted!
	if err := os.Chmod(subFile, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(subDir, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCacheConfig(oath.Tier3, "immut", t3Root, true, false); err != nil {
		t.Fatalf("expected fully read-only Tier 3 immutable base to pass, got: %v", err)
	}

	// Symlink inside Tier 3 immutable base -> rejected!
	if err := os.Chmod(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(subFile, filepath.Join(subDir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(subDir, 0o555); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCacheConfig(oath.Tier3, "immut", t3Root, true, false); err == nil {
		t.Fatalf("expected symlink inside Tier 3 immutable base to be rejected")
	}
}

func TestSupervisor_UnsatisfiedClaimEnvErrorFlagInjectionAndAmbientPATH(t *testing.T) {
	sup := NewSupervisor(gotest.NewAdapter())

	// P1-06: platform-exempt skipped case mapped to a claim leaves CaseClaimLink.Satisfied=false
	// and UnmappedClaims empty -> Supervisor MUST return VerdictFail!
	skipStream := strings.Join([]string{
		`{"Action":"start","Package":"example.com/p"}`,
		`{"Action":"run","Package":"example.com/p","Test":"TestWin"}`,
		`{"Action":"skip","Package":"example.com/p","Test":"TestWin","Elapsed":0.0}`,
		`{"Action":"pass","Package":"example.com/p","Elapsed":0.01}`,
	}, "\n") + "\n"
	claimRes, err := sup.ParseExternalGoTestStream(strings.NewReader(skipStream), oath.RunSpec{
		RunID:          "claim-1",
		Platform:       "linux/amd64",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		PreDeclaredPlatforms: map[string]oath.PlatformRule{
			"example.com/p/TestWin": {RequiredPlatforms: []string{"windows/amd64"}},
		},
		ClaimMappings: map[string][]string{
			"example.com/p/TestWin": {"CLM-WIN"},
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(claimRes.UnmappedClaims) != 0 {
		t.Fatalf("expected empty UnmappedClaims for observed skip, got %v", claimRes.UnmappedClaims)
	}
	if len(claimRes.CaseClaimLinks) != 1 || claimRes.CaseClaimLinks[0].Satisfied {
		t.Fatalf("expected unsatisfied CaseClaimLink, got %+v", claimRes.CaseClaimLinks)
	}
	if claimRes.DomainVerdict != oath.VerdictFail {
		t.Fatalf("expected VerdictFail when any CaseClaimLink is unsatisfied, got %s", claimRes.DomainVerdict)
	}

	// P1-20: ParseExternalGoTestStream propagates BuildMinimalEnv errors (fail closed).
	envErrRes, err := sup.ParseExternalGoTestStream(strings.NewReader(skipStream), oath.RunSpec{
		RunID:          "env-err",
		Platform:       "linux/amd64",
		IsolationProps: oath.IsolationProperties{ExternalSupervisor: true},
		AllowedEnv:     map[string]string{"PATH": "relative/path"},
	})
	if err == nil {
		t.Fatalf("expected BuildMinimalEnv error to propagate")
	}
	if envErrRes.DomainVerdict != oath.VerdictUnknown {
		t.Fatalf("expected VerdictUnknown on env error, got %s", envErrRes.DomainVerdict)
	}

	// P2-04: Reject flag injection via positional package arguments (-count=0, -exec=...).
	for _, badPkg := range []string{"-count=0", "-exec=/bin/sh", "--race"} {
		flagRes, err := sup.RunGoTest(context.Background(), oath.RunSpec{
			RunID:         "flag-inj",
			WorkDir:       t.TempDir(),
			IsolationTier: oath.Tier2,
			NoCache:       true,
		}, []string{badPkg, "./..."})
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
			t.Fatalf("expected PolicyViolation for package flag %q, got %v", badPkg, err)
		}
		if flagRes.DomainVerdict != oath.VerdictUnknown {
			t.Fatalf("expected VerdictUnknown for rejected package flag %q, got %s", badPkg, flagRes.DomainVerdict)
		}
	}

	// P1-20: Ambient os.Environ() PATH shim must NOT be used when spec.AllowedEnv omits PATH.
	shimDir := t.TempDir()
	shimPath := filepath.Join(shimDir, "fakego-only-in-ambient")
	if err := os.WriteFile(shimPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := sup.RunGoTest(context.Background(), oath.RunSpec{
		RunID:         "ambient-shim",
		Command:       "fakego-only-in-ambient",
		WorkDir:       t.TempDir(),
		IsolationTier: oath.Tier2,
		NoCache:       true,
	}, []string{"./..."}); err == nil {
		t.Fatalf("expected Supervisor to ignore ambient PATH shim")
	}

	// P1-15: computeInvocationDigest matches receipt.SHA256Canonical (RFC 8785).
	spec := oath.RunSpec{WorkDir: "/repo", Platform: "linux/amd64", Profile: "go", Purpose: "ci", Group: "g1", NoCache: true}
	gotDig, err := computeInvocationDigest("/usr/local/go/bin/go", []string{"test", "-json", "./..."}, spec)
	if err != nil {
		t.Fatalf("computeInvocationDigest: %v", err)
	}
	wantDig, err := receipt.SHA256Canonical(map[string]any{
		"command":  "/usr/local/go/bin/go",
		"args":     []string{"test", "-json", "./..."},
		"work_dir": "/repo",
		"platform": "linux/amd64",
		"profile":  "go",
		"purpose":  "ci",
		"group":    "g1",
		"no_cache": true,
	})
	if err != nil {
		t.Fatalf("SHA256Canonical: %v", err)
	}
	if gotDig != wantDig {
		t.Fatalf("invocation digest mismatch: got %s want %s", gotDig, wantDig)
	}
}

func TestGroupScheduler_RogueWorkerPostSealAndPersistence(t *testing.T) {
	// 1. Rogue/unassigned runID in RecordAuthoritativeOutcome rejected WITHOUT freezing healthy group.
	sched := NewGroupScheduler(1, 4)
	key := GroupKey{
		ProjectID:            "proj",
		EffectiveInputDigest: "sha256:healthy",
		Profile:              "go",
		Purpose:              "ci",
		Group:                "g1",
	}
	if _, _, err := sched.Plan(key, "run-legit", "worker-1"); err != nil {
		t.Fatal(err)
	}
	if err := sched.RecordAuthoritativeOutcome(key, "run-legit", oath.VerdictPass, map[string]oath.CaseOutcomeStatus{"p/T": oath.CasePass}); err != nil {
		t.Fatalf("legit outcome failed: %v", err)
	}
	if err := sched.RecordAuthoritativeOutcome(key, "run-rogue", oath.VerdictFail, map[string]oath.CaseOutcomeStatus{"p/T": oath.CaseFail}); err == nil {
		t.Fatalf("expected rogue runID to be rejected in RecordAuthoritativeOutcome")
	}
	if frozen, _ := sched.IsFrozen(key); frozen {
		t.Fatalf("rogue worker must NOT freeze a healthy group")
	}

	// 2. Post-seal immutability: reject RecordEvent and CompleteAttempt once attempt is terminal.
	if err := sched.CompleteAttempt(key, "run-legit", &oath.RunResult{
		RunID:          "run-legit",
		DomainVerdict:  oath.VerdictPass,
		ExecutionError: oath.NullExecutionError(),
	}); err != nil {
		t.Fatalf("complete pass failed: %v", err)
	}
	if _, err := sched.RecordEvent(key, "run-legit", "evt-after", "p/T", oath.CaseFail, []byte(`{"after":true}`)); err == nil {
		t.Fatalf("expected RecordEvent on sealed attempt to be rejected")
	}
	if err := sched.CompleteAttempt(key, "run-legit", &oath.RunResult{
		RunID:          "run-legit",
		DomainVerdict:  oath.VerdictFail,
		ExecutionError: oath.NullExecutionError(),
	}); err == nil {
		t.Fatalf("expected CompleteAttempt on sealed attempt to be rejected")
	}

	// 3. Cross-restart durable persistence via NewPersistentGroupScheduler (syscall.Flock + DecodeStrictJSON).
	statePath := filepath.Join(t.TempDir(), "scheduler.json")
	ps1, err := NewPersistentGroupScheduler(statePath, 1, 4)
	if err != nil {
		t.Fatalf("NewPersistentGroupScheduler 1: %v", err)
	}
	dfKey := GroupKey{
		ProjectID:            "proj",
		EffectiveInputDigest: "sha256:df-persist",
		Profile:              "go",
		Purpose:              "ci",
		Group:                "g-df",
	}
	if _, _, err := ps1.Plan(dfKey, "run-df-1", "w1"); err != nil {
		t.Fatal(err)
	}
	if err := ps1.CompleteAttempt(dfKey, "run-df-1", &oath.RunResult{
		RunID:         "run-df-1",
		DomainVerdict: oath.VerdictFail,
		// Intentionally zero-value ExecutionError to verify wrapper handles Present==false.
	}); err != nil {
		t.Fatalf("CompleteAttempt df failed: %v", err)
	}

	// Reopen in a fresh scheduler instance (simulates a new CI process).
	ps2, err := NewPersistentGroupScheduler(statePath, 1, 4)
	if err != nil {
		t.Fatalf("NewPersistentGroupScheduler 2: %v", err)
	}
	if hasFail, orig := ps2.HasPersistentFailure("proj", "sha256:df-persist"); !hasFail || orig != "run-df-1" {
		t.Fatalf("expected persistent failure run-df-1 after reopen, got hasFail=%v orig=%q", hasFail, orig)
	}
	if _, _, err := ps2.Plan(GroupKey{
		ProjectID:            "proj",
		EffectiveInputDigest: "sha256:df-persist",
		Profile:              "go",
		Purpose:              "ci",
		Group:                "g-df-reshard",
	}, "run-df-2", "w2"); err == nil {
		t.Fatalf("expected persistent domain failure to block replan across restart")
	}
	if snap, ok := ps2.Snapshot(dfKey); !ok || len(snap.Attempts) != 1 || snap.Attempts[0].State != AttemptDomainFailed {
		t.Fatalf("expected persisted attempt snapshot with AttemptDomainFailed, got ok=%v snap=%+v", ok, snap)
	}
	if ps2.WorkersUsed() != 1 {
		t.Fatalf("expected WorkersUsed=1 after reopen, got %d", ps2.WorkersUsed())
	}

	// 4. Strictly read-only LoadSchedulerSnapshot works on a 0500 read-only dir with zero .lock creation
	//    and preserves colon-containing ProjectIDs without delimiter ambiguity.
	roDir := t.TempDir()
	roState := filepath.Join(roDir, "scheduler.json")
	ps3, err := NewPersistentGroupScheduler(roState, 1, 4)
	if err != nil {
		t.Fatalf("NewPersistentGroupScheduler 3: %v", err)
	}
	colonKey := GroupKey{
		ProjectID:            "org:team:repo",
		EffectiveInputDigest: "sha256:colon-test",
		Profile:              "go",
		Purpose:              "ci",
		Group:                "g-colon",
	}
	if _, _, err := ps3.Plan(colonKey, "run-colon-1", "w1"); err != nil {
		t.Fatal(err)
	}
	if err := ps3.CompleteAttempt(colonKey, "run-colon-1", &oath.RunResult{
		RunID:            "run-colon-1",
		DomainVerdict:    oath.VerdictFail,
		RawStdout:        []byte("SECRET_RAW_STDOUT_999"),
		RawStderr:        []byte("SECRET_RAW_STDERR_999"),
		InfraFaultReason: "SECRET_INFRA_REASON_999",
		ObservedCases: []oath.ObservedCase{{
			ID:         "pkg/TestFail",
			Status:     oath.CaseFail,
			Diagnostic: "SECRET_DIAG_999",
		}},
	}); err != nil {
		t.Fatal(err)
	}
	// P2-P1-3: scheduler.json on disk MUST NOT contain raw stdout/stderr/infra/case diagnostics!
	rawSchedDisk, err := os.ReadFile(roState)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET_RAW_STDOUT_999", "SECRET_RAW_STDERR_999", "SECRET_INFRA_REASON_999", "SECRET_DIAG_999"} {
		if strings.Contains(string(rawSchedDisk), secret) {
			t.Fatalf("P2-P1-3 REGRESSION: scheduler.json on disk leaked %q!", secret)
		}
	}
	_ = os.Remove(roState + ".lock")
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(roDir, 0o700) }()

	recs, pfs, err := LoadSchedulerSnapshot(roState)
	if err != nil {
		t.Fatalf("LoadSchedulerSnapshot on read-only dir failed: %v", err)
	}
	if _, statErr := os.Lstat(roState + ".lock"); !os.IsNotExist(statErr) {
		t.Fatal("LoadSchedulerSnapshot unexpectedly created a .lock file")
	}
	if len(recs) != 1 || len(pfs) != 1 {
		t.Fatalf("expected 1 group and 1 persistent failure, got recs=%d pfs=%d", len(recs), len(pfs))
	}
	if pfs[0].ProjectID != "org:team:repo" || pfs[0].EffectiveInputDigest != "sha256:colon-test" || pfs[0].OriginatingRunID != "run-colon-1" {
		t.Fatalf("unexpected typed PersistentFailureRecord: %+v", pfs[0])
	}
	if res := recs[0].Attempts[0].Result; res == nil || len(res.RawStdout) != 0 || len(res.RawStderr) != 0 || res.ObservedCases[0].Diagnostic != "" || strings.Contains(res.InfraFaultReason, "SECRET") {
		t.Fatalf("P2-P1-3 REGRESSION: LoadSchedulerSnapshot exposed raw diagnostics: %+v", res)
	}

	// Symlink scheduler state AND symlinked ancestor rejected fail-closed (P2-P0-1).
	symDir := t.TempDir()
	symState := filepath.Join(symDir, "sym-sched.json")
	if err := os.Symlink(roState, symState); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSchedulerSnapshot(symState); err == nil {
		t.Fatal("expected LoadSchedulerSnapshot to reject symlink scheduler state")
	}
	symParent := filepath.Join(symDir, "sym-parent")
	if err := os.Symlink(roDir, symParent); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSchedulerSnapshot(filepath.Join(symParent, "scheduler.json")); err == nil {
		t.Fatal("P2-P0-1 REGRESSION: LoadSchedulerSnapshot allowed symlinked ancestor")
	}
	if _, err := NewPersistentGroupScheduler(filepath.Join(symParent, "new-sched.json"), 1, 2); err == nil {
		t.Fatal("P2-P0-1 REGRESSION: NewPersistentGroupScheduler allowed symlinked ancestor")
	}
}

func TestGroupScheduler_ActiveWorkerBudgetAllowsUnlimitedSequentialRuns(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "scheduler.json")

	// 1. Six sequential completed runs with GlobalWorkerBudget=4 MUST ALL SUCCEED
	//    (completed jobs release active worker slots instead of permanently wedging the scheduler).
	for i := 1; i <= 6; i++ {
		ps, err := NewPersistentGroupScheduler(statePath, 1, 4)
		if err != nil {
			t.Fatalf("open scheduler run %d: %v", i, err)
		}
		key := GroupKey{
			ProjectID:            "proj-budget",
			EffectiveInputDigest: fmt.Sprintf("sha256:seq-%d", i),
			Profile:              "go-core",
			Purpose:              "contract",
			Group:                "grp-main",
		}
		runID := fmt.Sprintf("run-seq-%d", i)
		if _, dup, err := ps.Plan(key, runID, "verifier"); err != nil || dup {
			t.Fatalf("sequential run #%d with budget=4 failed: dup=%v err=%v", i, dup, err)
		}
		if err := ps.CompleteAttempt(key, runID, &oath.RunResult{
			RunID:               runID,
			DomainVerdict:       oath.VerdictPass,
			StreamClosedCleanly: true,
			ExecutionError:      oath.NullExecutionError(),
		}); err != nil {
			t.Fatalf("complete sequential run #%d: %v", i, err)
		}
		if gotActive := ps.ActiveWorkers(); gotActive != 0 {
			t.Fatalf("expected 0 active workers after completion #%d, got %d", i, gotActive)
		}
	}

	// 2. Four concurrently active (in-flight) workers MUST still enforce GlobalWorkerBudget=4,
	//    blocking a 5th concurrent worker until one completes!
	ps, err := NewPersistentGroupScheduler(statePath, 1, 4)
	if err != nil {
		t.Fatalf("reopen scheduler: %v", err)
	}
	if ps.WorkersUsed() != 6 {
		t.Fatalf("expected cumulative WorkersUsed=6, got %d", ps.WorkersUsed())
	}
	for i := 1; i <= 4; i++ {
		k := GroupKey{ProjectID: "proj-budget", EffectiveInputDigest: fmt.Sprintf("sha256:conc-%d", i), Profile: "go-core", Purpose: "contract", Group: "grp-main"}
		if _, _, err := ps.Plan(k, fmt.Sprintf("run-conc-%d", i), "verifier"); err != nil {
			t.Fatalf("concurrent plan #%d failed: %v", i, err)
		}
	}
	if ps.ActiveWorkers() != 4 {
		t.Fatalf("expected ActiveWorkers=4, got %d", ps.ActiveWorkers())
	}
	k5 := GroupKey{ProjectID: "proj-budget", EffectiveInputDigest: "sha256:conc-5", Profile: "go-core", Purpose: "contract", Group: "grp-main"}
	if _, _, err := ps.Plan(k5, "run-conc-5", "verifier"); err == nil {
		t.Fatal("expected 5th concurrent in-flight worker to be blocked by GlobalWorkerBudget=4")
	}

	// Completing conc-1 frees a slot so conc-5 succeeds immediately!
	k1 := GroupKey{ProjectID: "proj-budget", EffectiveInputDigest: "sha256:conc-1", Profile: "go-core", Purpose: "contract", Group: "grp-main"}
	if err := ps.CompleteAttempt(k1, "run-conc-1", &oath.RunResult{
		RunID:          "run-conc-1",
		DomainVerdict:  oath.VerdictPass,
		ExecutionError: oath.NullExecutionError(),
	}); err != nil {
		t.Fatalf("complete conc-1: %v", err)
	}
	if _, _, err := ps.Plan(k5, "run-conc-5", "verifier"); err != nil {
		t.Fatalf("expected conc-5 to succeed after conc-1 freed a slot: %v", err)
	}
}

func TestGroupScheduler_ConfirmedDeadOwnerReconciliationAndCrossRunnerSafety(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "scheduler.json")
	ps, err := NewPersistentGroupScheduler(statePath, 2, 1)
	if err != nil {
		t.Fatalf("NewPersistentGroupScheduler: %v", err)
	}
	key := GroupKey{
		ProjectID:            "proj-dead",
		EffectiveInputDigest: "sha256:dead-owner-1",
		Profile:              "go-core",
		Purpose:              "contract",
		Group:                "commit:abc123",
	}

	// 1. Acquire kernel execution lock BEFORE planning attempt.
	releaseOwnerLock, err := AcquireRunExecutionLock(statePath, "run-dead-1")
	if err != nil {
		t.Fatalf("AcquireRunExecutionLock: %v", err)
	}
	assigned, dup, err := ps.PlanWithOwnerMeta(key, "run-dead-1", "verifier", LocalHostID(), true)
	if err != nil || dup || assigned != "run-dead-1" {
		t.Fatalf("PlanWithOwnerMeta: assigned=%q dup=%v err=%v", assigned, dup, err)
	}
	if ps.ActiveWorkers() != 1 {
		t.Fatalf("expected ActiveWorkers=1, got %d", ps.ActiveWorkers())
	}

	// 2. While owner holds the kernel flock, TryProbeRunExecutionStopped MUST report ALIVE (false),
	//    and ReconcileConfirmedDeadOwner(confirmedStopped=false) MUST refuse reconciliation!
	stopped, probeRel, err := TryProbeRunExecutionStopped(statePath, "run-dead-1")
	if err != nil || stopped || probeRel != nil {
		t.Fatalf("expected live owner flock to report stopped=false, got stopped=%v err=%v", stopped, err)
	}
	if rec, err := ps.ReconcileConfirmedDeadOwner(key, "run-dead-1", false, oath.ReasonInfraFault); err == nil || rec {
		t.Fatalf("expected ReconcileConfirmedDeadOwner(confirmedStopped=false) to fail closed, got rec=%v err=%v", rec, err)
	}

	// 3. Simulate unexpected process death (release flock WITHOUT CompleteAttempt and WITHOUT deleting lock file).
	//    Manually recreate unlocked lock file inode to mirror SIGKILL leaving the lock file behind.
	releaseOwnerLock()
	lockPath, err := runExecutionLockPath(statePath, "run-dead-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	stopped, probeRel, err = TryProbeRunExecutionStopped(statePath, "run-dead-1")
	if err != nil || !stopped || probeRel == nil {
		t.Fatalf("expected dead owner lock file to confirm stopped=true, got stopped=%v err=%v", stopped, err)
	}
	reconciled, err := ps.ReconcileConfirmedDeadOwner(key, "run-dead-1", true, oath.ReasonInfraFault)
	probeRel(reconciled)
	if err != nil || !reconciled {
		t.Fatalf("ReconcileConfirmedDeadOwner failed: reconciled=%v err=%v", reconciled, err)
	}
	// Slot MUST now be released (ActiveWorkers == 0)!
	if ps.ActiveWorkers() != 0 {
		t.Fatalf("expected ActiveWorkers=0 after dead-owner reconciliation, got %d", ps.ActiveWorkers())
	}
	// Second reconciliation call MUST be idempotent (returns false, nil).
	reconciled2, err := ps.ReconcileConfirmedDeadOwner(key, "run-dead-1", true, oath.ReasonInfraFault)
	if err != nil || reconciled2 {
		t.Fatalf("expected idempotent second ReconcileConfirmedDeadOwner -> (false, nil), got (%v, %v)", reconciled2, err)
	}

	// 4. Concurrent waiters racing to claim RetryInfraFault: EXACTLY ONE MUST WIN!
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			newRun := fmt.Sprintf("run-retry-race-%d", idx)
			if rErr := ps.RetryInfraFaultWithOwnerMeta(key, "run-dead-1", newRun, "verifier", LocalHostID(), true); rErr == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected EXACTLY 1 concurrent waiter to win RetryInfraFault, got %d", wins.Load())
	}
	if ps.ActiveWorkers() != 1 {
		t.Fatalf("expected ActiveWorkers=1 for winning retry attempt, got %d", ps.ActiveWorkers())
	}

	// 5. Missing lock file (deleted externally) MUST return stopped=false (UNKNOWN, never assumed dead).
	snap, _ := ps.Snapshot(key)
	stoppedMissing, _, err := TryProbeRunExecutionStopped(statePath, snap.ActiveRunID)
	if err != nil || stoppedMissing {
		t.Fatalf("missing lock file must be treated as unknown (stopped=false), got stopped=%v err=%v", stoppedMissing, err)
	}

	// 6. Unsupported schema_version MUST fail closed with StatusPolicyViolation in BOTH loader paths.
	badVerPath := filepath.Join(dir, "bad-schema.json")
	if err := os.WriteFile(badVerPath, []byte(`{"schema_version":99,"total_workers_used":0,"groups":[],"persistent_failures":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPersistentGroupScheduler(badVerPath, 1, 2); err == nil {
		t.Fatal("expected NewPersistentGroupScheduler to reject unsupported schema_version 99")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
			t.Fatalf("expected StatusPolicyViolation for schema_version 99, got %v", err)
		}
	}
	if _, _, err := LoadSchedulerSnapshot(badVerPath); err == nil {
		t.Fatal("expected LoadSchedulerSnapshot to reject unsupported schema_version 99")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
			t.Fatalf("expected LoadSchedulerSnapshot StatusPolicyViolation for schema_version 99, got %v", err)
		}
	}
	// ISSUE1-P2-1: schema_version 2 MUST reject persistent_failure with omitted/zero digest_version!
	badV2ZeroDV := filepath.Join(dir, "bad-v2-zero-dv.json")
	if err := os.WriteFile(badV2ZeroDV, []byte(`{"schema_version":2,"total_workers_used":1,"groups":[],"persistent_failures":[{"project_id":"p","effective_input_digest":"d","run_id":"r"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadSchedulerSnapshot(badV2ZeroDV); err == nil {
		t.Fatal("ISSUE1-P2-1 REGRESSION: schema_version 2 must reject digest_version 0")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation {
			t.Fatalf("expected StatusPolicyViolation for schema_version 2 digest_version 0, got %v", err)
		}
	}
}

func TestGroupScheduler_LegacyV1ToV2MigrationAndUnresolvedBlock(t *testing.T) {
	const (
		proj         = "github.com/acme/upgrade-test"
		v1DigestC    = "1111111111111111111111111111111111111111111111111111111111111111"
		v1DigestCPr  = "2222222222222222222222222222222222222222222222222222222222222222"
		v2DigestTree = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		origRunID    = "attest-b27f332-orig-1"
	)
	b27f332JSON := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [],
  "persistent_failures": [
    {
      "project_id": %q,
      "effective_input_digest": %q,
      "run_id": %q
    }
  ]
}`, proj, v1DigestC, origRunID)

	metaC := PersistentFailureRecord{
		ProjectID:            proj,
		EffectiveInputDigest: v2DigestTree,
		TreeContentDigest:    "tree-digest-c",
		OriginatingCommit:    "commit-c",
		PolicyDigest:         "pol-digest-1",
		SpecIdentity:         "spec-digest-1",
		Platform:             "linux/amd64",
		Profile:              "go-core",
		Purpose:              "contract",
		VerifierID:           "gotest-tier2",
	}

	// Path A: b27f332 failure on C -> upgrade -> request on C (migrates to V2 with provenance) -> request on C' (hits V2!).
	pathA := filepath.Join(t.TempDir(), "scheduler-a.json")
	if err := os.WriteFile(pathA, []byte(b27f332JSON), 0o600); err != nil {
		t.Fatal(err)
	}
	schedA, err := NewPersistentGroupScheduler(pathA, 1, 4)
	if err != nil {
		t.Fatalf("open b27f332 state A: %v", err)
	}
	matchedRun, unres, unresRun, err := schedA.CheckOrMigratePersistentFailure(proj, v2DigestTree, v1DigestC, metaC)
	if err != nil || unres || unresRun != "" || matchedRun != origRunID {
		t.Fatalf("Path A migrate on C: matched=%q unres=%v unresRun=%q err=%v", matchedRun, unres, unresRun, err)
	}
	// Verify migrated V2 record on disk preserves V1 provenance and schema_version 2.
	_, pfsA, err := LoadSchedulerSnapshot(pathA)
	if err != nil || len(pfsA) != 1 {
		t.Fatalf("LoadSchedulerSnapshot A: len=%d err=%v", len(pfsA), err)
	}
	if pfsA[0].DigestVersion != 2 || pfsA[0].MigratedFromDigest != v1DigestC || pfsA[0].EffectiveInputDigest != v2DigestTree || pfsA[0].OriginatingRunID != origRunID || pfsA[0].TreeContentDigest != "tree-digest-c" {
		t.Fatalf("unexpected migrated V2 record: %+v", pfsA[0])
	}
	// Amended C' (different V1 digest, SAME V2 tree digest) MUST now hit V2 immediately!
	matchedCPr, unresCPr, _, err := schedA.CheckOrMigratePersistentFailure(proj, v2DigestTree, v1DigestCPr, metaC)
	if err != nil || unresCPr || matchedCPr != origRunID {
		t.Fatalf("Path A amended C' expected V2 hit %q, got matched=%q unres=%v err=%v", origRunID, matchedCPr, unresCPr, err)
	}

	// Path B: b27f332 failure on C -> upgrade -> FIRST post-upgrade request is ALREADY amended C'!
	// V1(C') cannot match V1(C) -> MUST stay blocked fail-closed as unresolved legacy failure!
	pathB := filepath.Join(t.TempDir(), "scheduler-b.json")
	if err := os.WriteFile(pathB, []byte(b27f332JSON), 0o600); err != nil {
		t.Fatal(err)
	}
	schedB, err := NewPersistentGroupScheduler(pathB, 1, 4)
	if err != nil {
		t.Fatalf("open b27f332 state B: %v", err)
	}
	matchedB, unresB, unresRunB, err := schedB.CheckOrMigratePersistentFailure(proj, v2DigestTree, v1DigestCPr, metaC)
	if err != nil || matchedB != "" || !unresB || unresRunB != origRunID {
		t.Fatalf("Path B direct C' must stay blocked as unresolved legacy failure: matched=%q unres=%v unresRun=%q err=%v", matchedB, unresB, unresRunB, err)
	}
	// Direct Plan on C' MUST ALSO fail closed with StatusInconclusive while legacy failure is unresolved!
	if _, _, pErr := schedB.Plan(GroupKey{
		ProjectID:            proj,
		EffectiveInputDigest: v2DigestTree,
		Profile:              "go-core",
		Purpose:              "contract",
		Group:                "commit:c-prime",
	}, "run-c-prime", "verifier"); pErr == nil {
		t.Fatal("Path B expected Plan on C' to fail closed while unresolved legacy failure exists")
	} else {
		var ge *oath.GateError
		if !errors.As(pErr, &ge) || ge.Status != oath.StatusInconclusive || ge.ReasonCode != oath.ReasonIncompleteExecution {
			t.Fatalf("Path B expected StatusInconclusive/ReasonIncompleteExecution, got %v", pErr)
		}
	}
	// Explicit operator reconciliation promotes it to V2 so C' is now matched as StatusFailed!
	if err := schedB.ReconcileLegacyFailure(proj, v1DigestC, v2DigestTree, metaC); err != nil {
		t.Fatalf("ReconcileLegacyFailure: %v", err)
	}
	matchedAfterRec, unresAfterRec, _, err := schedB.CheckOrMigratePersistentFailure(proj, v2DigestTree, v1DigestCPr, metaC)
	if err != nil || unresAfterRec || matchedAfterRec != origRunID {
		t.Fatalf("after ReconcileLegacyFailure expected V2 hit %q, got matched=%q unres=%v err=%v", origRunID, matchedAfterRec, unresAfterRec, err)
	}
}

func TestGroupScheduler_PlanReverifyAfterSealedPassCoalescesAndDetectsConflict(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "scheduler.json")
	ps, err := NewPersistentGroupScheduler(statePath, 2, 1)
	if err != nil {
		t.Fatalf("NewPersistentGroupScheduler: %v", err)
	}
	key := GroupKey{
		ProjectID:            "proj-reverify",
		EffectiveInputDigest: "sha256:reverify-1",
		Profile:              "go-core",
		Purpose:              "contract",
		Group:                "commit:ccc111",
	}
	// Initial sealed passing attempt.
	if _, dup, err := ps.PlanWithOwnerMeta(key, "run-pass-1", "verifier", LocalHostID(), true); err != nil || dup {
		t.Fatalf("initial Plan: dup=%v err=%v", dup, err)
	}
	if err := ps.CompleteAttempt(key, "run-pass-1", &oath.RunResult{
		RunID:               "run-pass-1",
		DomainVerdict:       oath.VerdictPass,
		StreamClosedCleanly: true,
		ExecutionError:      oath.NullExecutionError(),
		ObservedCases:       []oath.ObservedCase{{ID: "pkg/TestA", Status: oath.CasePass}},
	}); err != nil {
		t.Fatalf("initial CompleteAttempt: %v", err)
	}

	// 1. Race 8 concurrent callers trying PlanReverifyAfterSealedPass with expectedPrevRunID="run-pass-1":
	//    EXACTLY ONE caller MUST win (dup==false) and hold the sole GlobalWorkerBudget=1 slot!
	var (
		wins       atomic.Int32
		dups       atomic.Int32
		winningRun atomic.Value
		wg         sync.WaitGroup
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		idx := i
		go func() {
			defer wg.Done()
			rid := fmt.Sprintf("run-reverify-%d", idx)
			assigned, dup, pErr := ps.PlanReverifyAfterSealedPass(key, "run-pass-1", rid, "verifier", LocalHostID(), true)
			if pErr != nil {
				t.Errorf("concurrent PlanReverifyAfterSealedPass #%d unexpected err: %v", idx, pErr)
				return
			}
			if !dup {
				wins.Add(1)
				winningRun.Store(assigned)
			} else {
				dups.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || dups.Load() != 7 {
		t.Fatalf("expected 1 reverify owner and 7 coalesced waiters, got wins=%d dups=%d", wins.Load(), dups.Load())
	}
	if ps.ActiveWorkers() != 1 {
		t.Fatalf("expected ActiveWorkers=1 during active re-verification, got %d", ps.ActiveWorkers())
	}

	// Unrelated group MUST be blocked by GlobalWorkerBudget=1 while re-verification runs!
	otherKey := GroupKey{
		ProjectID:            "proj-reverify",
		EffectiveInputDigest: "sha256:other-2",
		Profile:              "go-core",
		Purpose:              "contract",
		Group:                "commit:ddd222",
	}
	if _, _, err := ps.Plan(otherKey, "run-other-1", "verifier"); err == nil {
		t.Fatal("expected unrelated group to be blocked by GlobalWorkerBudget=1 during re-verification")
	}

	// Complete winning re-verification as VerdictPass -> releases worker slot!
	winID := winningRun.Load().(string)
	if err := ps.CompleteAttempt(key, winID, &oath.RunResult{
		RunID:               winID,
		DomainVerdict:       oath.VerdictPass,
		StreamClosedCleanly: true,
		ExecutionError:      oath.NullExecutionError(),
		ObservedCases:       []oath.ObservedCase{{ID: "pkg/TestA", Status: oath.CasePass}},
	}); err != nil {
		t.Fatalf("complete reverify pass: %v", err)
	}
	if ps.ActiveWorkers() != 0 {
		t.Fatalf("expected ActiveWorkers=0 after reverify pass, got %d", ps.ActiveWorkers())
	}

	// 2. CAS guard: delayed caller still holding stale expectedPrevRunID="run-pass-1" MUST coalesce onto winID!
	assignedLate, dupLate, err := ps.PlanReverifyAfterSealedPass(key, "run-pass-1", "run-reverify-late", "verifier", LocalHostID(), true)
	if err != nil || !dupLate || assignedLate != winID {
		t.Fatalf("CAS guard failed: expected (winID=%q, dup=true, nil), got (%q, %v, %v)", winID, assignedLate, dupLate, err)
	}

	// 3. Explicit cold re-run with current expectedPrevRunID=winID that contradicts with VerdictFail
	//    MUST freeze the group with ReasonAuthoritativeConflict!
	if assigned3, dup3, err := ps.PlanReverifyAfterSealedPass(key, winID, "run-reverify-conflict", "verifier", LocalHostID(), true); err != nil || dup3 || assigned3 != "run-reverify-conflict" {
		t.Fatalf("cold reverify plan failed: assigned=%q dup=%v err=%v", assigned3, dup3, err)
	}
	cErr := ps.CompleteAttempt(key, "run-reverify-conflict", &oath.RunResult{
		RunID:               "run-reverify-conflict",
		DomainVerdict:       oath.VerdictFail,
		StreamClosedCleanly: true,
		ExecutionError:      oath.NullExecutionError(),
		ObservedCases:       []oath.ObservedCase{{ID: "pkg/TestA", Status: oath.CaseFail}},
	})
	if cErr == nil {
		t.Fatal("expected contradicting re-verification VerdictFail to return authoritative conflict")
	}
	var ge *oath.GateError
	if !errors.As(cErr, &ge) || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
		t.Fatalf("expected ReasonAuthoritativeConflict, got %v", cErr)
	}
	if frozen, _ := ps.IsFrozen(key); !frozen {
		t.Fatal("expected group to be frozen after contradicting re-verification")
	}
}

func TestGroupScheduler_MixedB27f332And3264f44UpgradeAndOriginatingCommit(t *testing.T) {
	const (
		proj          = "github.com/acme/mixed-upgrade"
		commitC       = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		commitCPrime  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		v1DigestC     = "1111111111111111111111111111111111111111111111111111111111111111"
		v2DigestTree  = "2222222222222222222222222222222222222222222222222222222222222222"
		v2DigestFixed = "3333333333333333333333333333333333333333333333333333333333333333"
		runB27        = "attest-b27f332-run-1"
		run326        = "attest-3264f44-run-2"
	)

	// 1. Mixed schema_version 1 state: C failed on b27f332 (v1DigestC -> runB27) AND on 3264f44 (v2DigestTree -> run326).
	mixedJSON := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 2,
  "groups": [
    {
      "key": {"ProjectID":%q,"EffectiveInputDigest":%q,"Profile":"go-core","Purpose":"contract","Group":"grp-main"},
      "active_run_id": %q,
      "attempts": [{"run_id":%q,"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{},"case_events":{},"case_verdicts":{}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {},
      "superseded_run_ids": {}
    },
    {
      "key": {"ProjectID":%q,"EffectiveInputDigest":%q,"Profile":"go-core","Purpose":"contract","Group":"commit:%s"},
      "active_run_id": %q,
      "attempts": [{"run_id":%q,"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{},"case_events":{},"case_verdicts":{}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {},
      "superseded_run_ids": {}
    }
  ],
  "persistent_failures": [
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q},
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q}
  ]
}`, proj, v1DigestC, runB27, runB27, proj, v2DigestTree, commitC, run326, run326, proj, v1DigestC, runB27, proj, v2DigestTree, run326)

	pathMixed := filepath.Join(t.TempDir(), "mixed.json")
	if err := os.WriteFile(pathMixed, []byte(mixedJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	schedMixed, err := NewPersistentGroupScheduler(pathMixed, 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	metaC := PersistentFailureRecord{
		ProjectID:         proj,
		TreeContentDigest: "tree-c",
		OriginatingCommit: commitC,
		PolicyDigest:      "pol-1",
		SpecIdentity:      "spec-1",
		Platform:          "linux/amd64",
		Profile:           "go-core",
		Purpose:           "contract",
		VerifierID:        "gotest-tier2",
	}
	// First check on C MUST reconcile BOTH v2DigestTree AND v1DigestC atomically, retaining BOTH runs!
	matchedRun, unres, _, err := schedMixed.CheckOrMigratePersistentFailure(proj, v2DigestTree, v1DigestC, metaC)
	if err != nil || unres || matchedRun == "" {
		t.Fatalf("mixed CheckOrMigrate on C failed: matched=%q unres=%v err=%v", matchedRun, unres, err)
	}
	_, pfs, err := LoadSchedulerSnapshot(pathMixed)
	if err != nil || len(pfs) != 1 {
		t.Fatalf("expected 1 unified V2 record and 0 unresolved legacy records, got len=%d pfs=%+v err=%v", len(pfs), pfs, err)
	}
	if pfs[0].DigestVersion != 2 || pfs[0].MigratedFromDigest != v1DigestC || pfs[0].OriginatingCommit != commitC {
		t.Fatalf("unexpected unified V2 record: %+v", pfs[0])
	}
	allRetained := append([]string{pfs[0].OriginatingRunID}, pfs[0].RelatedRunIDs...)
	hasB27, has326 := false, false
	for _, id := range allRetained {
		if id == runB27 {
			hasB27 = true
		}
		if id == run326 {
			has326 = true
		}
	}
	if !hasB27 || !has326 {
		t.Fatalf("expected BOTH %q and %q retained, got %v", runB27, run326, allRetained)
	}
	// Corrected tree MUST NOT be stalled by any leftover unresolved legacy entry!
	matchedFix, unresFix, _, err := schedMixed.CheckOrMigratePersistentFailure(proj, v2DigestFixed, "v1-fixed", metaC)
	if err != nil || unresFix || matchedFix != "" {
		t.Fatalf("corrected tree MUST NOT stall after mixed upgrade: matched=%q unres=%v err=%v", matchedFix, unresFix, err)
	}

	// 2. Self-healing: an already-half-migrated schema_version 2 file (V2 run326 + unresolved V1 runB27)
	//    MUST ALSO reconcile runB27 when C is checked instead of returning early on V2!
	halfMigJSON := fmt.Sprintf(`{
  "schema_version": 2,
  "total_workers_used": 2,
  "groups": [],
  "persistent_failures": [
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q,"digest_version":2,"tree_content_digest":"tree-c","policy_digest":"pol-1","spec_identity":"spec-1"},
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q,"digest_version":1}
  ]
}`, proj, v2DigestTree, run326, proj, v1DigestC, runB27)
	pathHalf := filepath.Join(t.TempDir(), "half-migrated.json")
	if err := os.WriteFile(pathHalf, []byte(halfMigJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	schedHalf, err := NewPersistentGroupScheduler(pathHalf, 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	if matched, unres, _, err := schedHalf.CheckOrMigratePersistentFailure(proj, v2DigestTree, v1DigestC, metaC); err != nil || unres || matched != run326 {
		t.Fatalf("half-migrated self-heal failed: matched=%q unres=%v err=%v", matched, unres, err)
	}
	_, pfsHalf, err := LoadSchedulerSnapshot(pathHalf)
	if err != nil || len(pfsHalf) != 1 || pfsHalf[0].DigestVersion != 2 || len(pfsHalf[0].RelatedRunIDs) != 1 || pfsHalf[0].RelatedRunIDs[0] != runB27 {
		t.Fatalf("expected half-migrated file to reconcile both runs cleanly, got pfs=%+v err=%v", pfsHalf, err)
	}

	// 3. Upgrading 3264f44 directly on metadata-only C':
	//    (a) WITH recorded commit:<C> group -> OriginatingCommit MUST be derived as commitC (NEVER commitCPrime)!
	state326WithGroup := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [
    {
      "key": {"ProjectID":%q,"EffectiveInputDigest":%q,"Profile":"go-core","Purpose":"contract","Group":"commit:%s"},
      "active_run_id": %q,
      "attempts": [{"run_id":%q,"attempt_number":1,"owner":"gotest-tier2","state":"domain_failed","events":{},"case_events":{},"case_verdicts":{}}],
      "persistent_domain_fail": true,
      "authoritative_verdict": "fail",
      "authoritative_cases": {},
      "superseded_run_ids": {}
    }
  ],
  "persistent_failures": [
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q}
  ]
}`, proj, v2DigestTree, commitC, run326, run326, proj, v2DigestTree, run326)
	path326A := filepath.Join(t.TempDir(), "s326-with-group.json")
	if err := os.WriteFile(path326A, []byte(state326WithGroup), 0o600); err != nil {
		t.Fatal(err)
	}
	sched326A, err := NewPersistentGroupScheduler(path326A, 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	metaCPrime := metaC
	metaCPrime.OriginatingCommit = commitCPrime
	if matched, unres, _, err := sched326A.CheckOrMigratePersistentFailure(proj, v2DigestTree, "v1-cprime", metaCPrime); err != nil || unres || matched != run326 {
		t.Fatalf("3264f44 direct C' upgrade failed: matched=%q unres=%v err=%v", matched, unres, err)
	}
	_, pfs326A, err := LoadSchedulerSnapshot(path326A)
	if err != nil || len(pfs326A) != 1 || pfs326A[0].OriginatingCommit != commitC {
		t.Fatalf("expected OriginatingCommit derived from recorded run as %q (NOT %q), got %+v", commitC, commitCPrime, pfs326A)
	}

	//    (b) WITHOUT recorded commit:<C> group -> OriginatingCommit MUST remain unknown ("", NEVER commitCPrime)!
	state326NoGroup := fmt.Sprintf(`{
  "schema_version": 1,
  "total_workers_used": 1,
  "groups": [],
  "persistent_failures": [
    {"project_id":%q,"effective_input_digest":%q,"run_id":%q}
  ]
}`, proj, v2DigestTree, run326)
	path326B := filepath.Join(t.TempDir(), "s326-no-group.json")
	if err := os.WriteFile(path326B, []byte(state326NoGroup), 0o600); err != nil {
		t.Fatal(err)
	}
	sched326B, err := NewPersistentGroupScheduler(path326B, 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	if matched, unres, _, err := sched326B.CheckOrMigratePersistentFailure(proj, v2DigestTree, "v1-cprime", metaCPrime); err != nil || unres || matched != run326 {
		t.Fatalf("3264f44 no-group direct C' upgrade failed: matched=%q unres=%v err=%v", matched, unres, err)
	}
	_, pfs326B, err := LoadSchedulerSnapshot(path326B)
	if err != nil || len(pfs326B) != 1 || pfs326B[0].OriginatingCommit != "" {
		t.Fatalf("expected unknown OriginatingCommit (\"\") when group absent (NEVER %q), got %+v", commitCPrime, pfs326B)
	}
}
