package sampled

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func makePlan(planID, seed string, minSamples, minBound uint64, effDigest string) SamplePlan {
	return SamplePlan{
		SchemaVersion:         SchemaVersionSamplePlan,
		PlanID:                planID,
		GeneratorID:           "gen.sort_props",
		GeneratorVersion:      "1.2.0",
		Distribution:          "uniform_int_slices",
		Domain:                "len in [0,64], elem in [-1000,1000]",
		MinSamples:            oath.Counter(minSamples),
		MinBound:              oath.Counter(minBound),
		SeedPolicy:            "preallocated",
		LockedSeed:            seed,
		DrawRule:              "chacha8_counter_from_locked_seed",
		EffectiveInputsDigest: effDigest,
		LockedAt:              time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestSampleStore_LockPersistAndRecordRun(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "sampled.json")
	st, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatalf("NewSampleStore: %v", err)
	}

	eff := sha256Hex("inputs-v1")
	plan := makePlan("plan-1", "seed-locked-1", 4, 64, eff)
	locked, err := st.LockPlanBeforeLaunch(plan)
	if err != nil {
		t.Fatalf("LockPlanBeforeLaunch: %v", err)
	}
	if locked.PlanDigest == "" {
		t.Fatal("expected computed PlanDigest")
	}

	// Idempotent re-lock of identical plan succeeds.
	if _, err := st.LockPlanBeforeLaunch(plan); err != nil {
		t.Fatalf("idempotent re-lock failed: %v", err)
	}

	// Re-locking with changed seed is strictly rejected.
	badSeedPlan := plan
	badSeedPlan.LockedSeed = "seed-posthoc"
	if _, err := st.LockPlanBeforeLaunch(badSeedPlan); err == nil {
		t.Fatal("expected post-hoc seed change on locked plan to be rejected")
	}

	// Run with wrong seed rejected.
	if _, err := st.RecordRun("plan-1", SampleRun{
		RunID:         "r-bad-seed",
		ShardID:       "0",
		Seed:          "wrong-seed",
		Draws:         []string{"d1", "d2", "d3", "d4"},
		ActualSamples: oath.Counter(4),
		ActualBound:   oath.Counter(64),
		Passed:        true,
	}); err == nil {
		t.Fatal("expected mismatched seed run to be rejected")
	}

	// Run with reduced samples rejected.
	if _, err := st.RecordRun("plan-1", SampleRun{
		RunID:         "r-low-samples",
		ShardID:       "0",
		Seed:          "seed-locked-1",
		Draws:         []string{"d1", "d2"},
		ActualSamples: oath.Counter(2),
		ActualBound:   oath.Counter(64),
		Passed:        true,
	}); err == nil {
		t.Fatal("expected reduced sample count to be rejected")
	}

	// Run with valid locked seed/samples/bound succeeds.
	out, err := st.RecordRun("plan-1", SampleRun{
		RunID:         "r-ok",
		ShardID:       "0",
		Seed:          "seed-locked-1",
		Draws:         []string{"d1", "d2", "d3", "d4"},
		ActualSamples: oath.Counter(4),
		ActualBound:   oath.Counter(64),
		Passed:        true,
	})
	if err != nil || !out.Accepted {
		t.Fatalf("expected valid run accepted, got out=%+v err=%v", out, err)
	}

	// Reopen store from disk (strict JSON decode check).
	st2, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatalf("reopen SampleStore: %v", err)
	}
	// New plan for same generator with weakened MinSamples rejected even after reopen!
	weak := makePlan("plan-2", "seed-2", 2, 64, eff)
	if _, err := st2.LockPlanBeforeLaunch(weak); err == nil {
		t.Fatal("expected generator min_samples weakening to be rejected")
	}
	// Weakened MinBound rejected.
	weakBound := makePlan("plan-3", "seed-3", 4, 32, eff)
	if _, err := st2.LockPlanBeforeLaunch(weakBound); err == nil {
		t.Fatal("expected generator min_bound weakening to be rejected")
	}
	// Changed domain rejected.
	weakDomain := makePlan("plan-4", "seed-4", 4, 64, eff)
	weakDomain.Domain = "len in [0,4]"
	if _, err := st2.LockPlanBeforeLaunch(weakDomain); err == nil {
		t.Fatal("expected generator domain weakening to be rejected")
	}
}

func TestSampleStore_PersistentFailureAcrossSeedAndShards(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "sampled.json")
	st, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatalf("NewSampleStore: %v", err)
	}

	eff := sha256Hex("inputs-same-bug")
	if _, err := st.LockPlanBeforeLaunch(makePlan("plan-a", "seed-a", 3, 32, eff)); err != nil {
		t.Fatal(err)
	}

	// Failure recorded on a REJECTED candidate retains counterexample & AuditRecord.
	out, err := st.RecordRun("plan-a", SampleRun{
		RunID:             "r-fail",
		ShardID:           "shard-0",
		Seed:              "seed-a",
		Draws:             []string{"[]", "[2,1]", "[1,1]"},
		ActualSamples:     oath.Counter(3),
		ActualBound:       oath.Counter(32),
		CandidateCommit:   "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		CandidateRejected: true,
		Passed:            false,
		Counterexample:    "[2, 1, 2] -> lost duplicate",
		FailureReason:     "multiset_mismatch",
		ExecutedAt:        time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC),
	})
	if err == nil || out.Accepted || out.RecordedFailure == nil {
		t.Fatalf("expected failure recorded, got out=%+v err=%v", out, err)
	}
	if !out.RecordedFailure.CandidateRejected || out.RecordedFailure.AuditRecord == nil {
		t.Fatalf("expected rejected candidate failure with AuditRecord, got %+v", out.RecordedFailure)
	}

	// Reopen and attempt a fresh passing run with NEW plan, NEW seed, NEW timestamp, DIFFERENT shard!
	st2, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st2.LockPlanBeforeLaunch(makePlan("plan-b", "seed-b-fresh", 3, 32, eff)); err != nil {
		t.Fatal(err)
	}
	out2, err := st2.RecordRun("plan-b", SampleRun{
		RunID:           "r-pass-new-seed",
		ShardID:         "shard-9",
		Seed:            "seed-b-fresh",
		Draws:           []string{"[1]", "[2]", "[3]"},
		ActualSamples:   oath.Counter(3),
		ActualBound:     oath.Counter(32),
		CandidateCommit: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Passed:          true,
		ExecutedAt:      time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
	})
	if err == nil || out2.Accepted || !out2.BlockedByPriorFailure || len(out2.PriorFailures) != 1 {
		t.Fatalf("new seed/timestamp/shard MUST NOT erase prior failure, got out=%+v err=%v", out2, err)
	}

	fails := st2.FailuresFor("gen.sort_props", eff)
	if len(fails) != 1 || fails[0].Counterexample != "[2, 1, 2] -> lost duplicate" {
		t.Fatalf("expected retained counterexample, got %+v", fails)
	}
}

func TestSampleStore_RejectsUnlockedRunAndSymlink(t *testing.T) {
	dir := t.TempDir()
	st, err := NewSampleStore(filepath.Join(dir, "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.RecordRun("never-locked", SampleRun{RunID: "r1", Passed: true}); err == nil {
		t.Fatal("expected unlocked run to be rejected")
	}

	// Symlinked store path must fail closed.
	target := filepath.Join(dir, "real.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSampleStore(link); err == nil {
		t.Fatal("expected symlinked store path to be rejected")
	}

	// Symlinked lock file must fail closed.
	lockLink := filepath.Join(dir, "ok.json.lock")
	if err := os.Symlink(target, lockLink); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSampleStore(filepath.Join(dir, "ok.json")); err == nil {
		t.Fatal("expected symlinked lock file to be rejected")
	}
}

func TestCheckReclassification(t *testing.T) {
	if err := CheckReclassification([]string{"case.enum.1", "case.enum.2"}, []string{"prop.sample.1"}); err != nil {
		t.Fatalf("disjoint sets should pass, got %v", err)
	}
	err := CheckReclassification([]string{"TestSort/Empty", "TestSort/Dups"}, []string{" testsort/dups "})
	if err == nil {
		t.Fatal("expected reclassification overlap to be rejected")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonAssuranceDowngrade {
		t.Fatalf("expected ReasonAssuranceDowngrade, got %v", err)
	}
}

func TestSampleStore_ConcurrentAccess(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "concurrent.json")
	st, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	eff := sha256Hex("concurrent-inputs")
	if _, err := st.LockPlanBeforeLaunch(makePlan("plan-c", "seed-c", 1, 10, eff)); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, err := st.RecordRun("plan-c", SampleRun{
				RunID:         fmt.Sprintf("run-%d", idx),
				ShardID:       fmt.Sprintf("s-%d", idx),
				Seed:          "seed-c",
				Draws:         []string{"x"},
				ActualSamples: oath.Counter(1),
				ActualBound:   oath.Counter(10),
				Passed:        true,
			})
			if err != nil {
				t.Errorf("concurrent RecordRun %d failed: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestSampleStore_P0_23_NormalizationAndImmutability(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "norm.json")
	st, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	eff := sha256Hex("inputs-norm")
	plan := makePlan("plan-1", "seed-1", 4, 32, eff)
	if _, err := st.LockPlanBeforeLaunch(plan); err != nil {
		t.Fatal(err)
	}

	// Trailing-space GeneratorID normalizes to "gen.sort_props" and cannot weaken floors.
	wsWeak := makePlan("plan-ws-weak", "seed-2", 2, 32, eff)
	wsWeak.GeneratorID = "gen.sort_props "
	if _, err := st.LockPlanBeforeLaunch(wsWeak); err == nil {
		t.Fatal("expected trailing-space GeneratorID floor weakening rejected")
	}

	// Record failure on canonical generator, then try passing with trailing-space GeneratorID.
	if _, err := st.RecordRun("plan-1", SampleRun{
		RunID:         "r-fail-canon",
		ShardID:       "0",
		Seed:          "seed-1",
		Draws:         []string{"a", "b", "c", "d"},
		ActualSamples: 4,
		ActualBound:   32,
		Passed:        false,
		FailureReason: "bug",
		ExecutedAt:    plan.LockedAt.Add(time.Minute),
	}); err == nil {
		t.Fatal("expected failing run error")
	}
	wsPlan := makePlan("plan-ws-ok", "seed-ws", 4, 32, eff)
	wsPlan.GeneratorID = "gen.sort_props "
	wsPlan.LockedAt = plan.LockedAt.Add(2 * time.Minute)
	if _, err := st.LockPlanBeforeLaunch(wsPlan); err != nil {
		t.Fatalf("LockPlanBeforeLaunch wsPlan: %v", err)
	}
	if out, err := st.RecordRun("plan-ws-ok", SampleRun{
		RunID:         "r-ws-pass",
		ShardID:       "1",
		Seed:          "seed-ws",
		Draws:         []string{"1", "2", "3", "4"},
		ActualSamples: 4,
		ActualBound:   32,
		Passed:        true,
		ExecutedAt:    wsPlan.LockedAt.Add(time.Minute),
	}); err == nil || !out.BlockedByPriorFailure {
		t.Fatalf("trailing-space GeneratorID MUST be blocked by prior failure, got out=%+v err=%v", out, err)
	}

	// Mutable Distribution, DrawRule, and SeedPolicy across plans for same generator MUST be rejected.
	for _, tc := range []struct {
		name   string
		mutate func(*SamplePlan)
	}{
		{"distribution", func(p *SamplePlan) { p.Distribution = "constant_empty" }},
		{"draw_rule", func(p *SamplePlan) { p.DrawRule = "fixed_zero" }},
		{"seed_policy", func(p *SamplePlan) { p.SeedPolicy = "fixed" }},
	} {
		t.Run("immutable_"+tc.name, func(t *testing.T) {
			p := makePlan("plan-mut-"+tc.name, "seed-mut", 4, 32, eff)
			tc.mutate(&p)
			if _, err := st.LockPlanBeforeLaunch(p); err == nil {
				t.Fatalf("expected mutable %s change rejected", tc.name)
			}
		})
	}

	// Pre-lock ExecutedAt rejected.
	if _, err := st.RecordRun("plan-1", SampleRun{
		RunID:         "r-prelock",
		ShardID:       "0",
		Seed:          "seed-1",
		Draws:         []string{"a", "b", "c", "d"},
		ActualSamples: 4,
		ActualBound:   32,
		Passed:        true,
		ExecutedAt:    plan.LockedAt.Add(-time.Second),
	}); err == nil {
		t.Fatal("expected pre-lock ExecutedAt rejected")
	}

	// Duplicate RunID rejected.
	if _, err := st.RecordRun("plan-1", SampleRun{
		RunID:         "r-fail-canon",
		ShardID:       "0",
		Seed:          "seed-1",
		Draws:         []string{"a", "b", "c", "d"},
		ActualSamples: 4,
		ActualBound:   32,
		Passed:        true,
		ExecutedAt:    plan.LockedAt.Add(3 * time.Minute),
	}); err == nil {
		t.Fatal("expected duplicate RunID rejected")
	}
}

func TestSampleStore_P1_11_Hardening(t *testing.T) {
	dir := t.TempDir()

	// Symlinked parent directory when leaf file does NOT exist yet MUST be rejected.
	realDir := filepath.Join(dir, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(dir, "sym_parent")
	if err := os.Symlink(realDir, symParent); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSampleStore(filepath.Join(symParent, "new_store.json")); err == nil {
		t.Fatal("expected symlinked parent directory rejected even when leaf does not exist")
	}

	// Empty schema_version on disk MUST be rejected.
	badSchemaPath := filepath.Join(dir, "bad_schema.json")
	if err := os.WriteFile(badSchemaPath, []byte(`{"schema_version":"","plans":[],"runs":[],"failures":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSampleStore(badSchemaPath); err == nil {
		t.Fatal("expected empty schema_version rejected")
	}

	// Cross-instance reload in FailuresFor.
	storePath := filepath.Join(dir, "shared.json")
	s1, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewSampleStore(storePath)
	if err != nil {
		t.Fatal(err)
	}
	eff := sha256Hex("cross-proc")
	plan := makePlan("plan-x", "seed-x", 2, 10, eff)
	if _, err := s1.LockPlanBeforeLaunch(plan); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.RecordRun("plan-x", SampleRun{
		RunID:         "r-x-fail",
		ShardID:       "0",
		Seed:          "seed-x",
		Draws:         []string{"a", "b"},
		ActualSamples: 2,
		ActualBound:   10,
		Passed:        false,
		FailureReason: "boom",
		ExecutedAt:    plan.LockedAt.Add(time.Minute),
	}); err == nil {
		t.Fatal("expected failure error")
	}
	fails := s2.FailuresFor("gen.sort_props", eff)
	if len(fails) != 1 || fails[0].RunID != "r-x-fail" {
		t.Fatalf("expected s2.FailuresFor to reload persisted failure from disk, got %+v", fails)
	}
}
