package runner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/adapter/gotest"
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

	// 1. Clean pass with real go test -json -count=1.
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
		Timeout:       30 * time.Second,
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
		IsolationTier: oath.Tier2,
		NoCache:       true,
		Timeout:       30 * time.Second,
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
		IsolationTier:  oath.Tier2,
		NoCache:        true,
		Timeout:        30 * time.Second,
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
