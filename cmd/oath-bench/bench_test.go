package main

import (
	"context"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestPairedOrderRotationSymmetryAndZeroFalseAccepts(t *testing.T) {
	ctx := context.Background()
	var seenOrder []string
	trials, sumA, sumB, abCnt, baCnt, err := RunPairedTrials(
		ctx,
		6,
		"task-constant",
		"rev-1",
		10,
		func(_ context.Context, _ int) (TrialMeasurement, error) {
			seenOrder = append(seenOrder, "A")
			return TrialMeasurement{
				TimeToFirstDiagnosticMS: 10.0,
				TimeToDecisionMS:        12.0,
				VerifierSeconds:         0.012,
				Accepted:                true,
				GroundTruthAccept:       true,
			}, nil
		},
		func(_ context.Context, _ int) (TrialMeasurement, error) {
			seenOrder = append(seenOrder, "B")
			return TrialMeasurement{
				ExtraAgentCommands:       3,
				DuplicateProcessLaunches: 6,
				TimeToFirstDiagnosticMS:  10.0,
				TimeToDecisionMS:         48.0,
				VerifierSeconds:          0.048,
				Accepted:                 true,
				GroundTruthAccept:        true,
			}, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if abCnt != 3 || baCnt != 3 {
		t.Fatalf("expected symmetric 3/3 rotation, got A/B=%d B/A=%d", abCnt, baCnt)
	}
	want := []string{"A", "B", "B", "A", "A", "B", "B", "A", "A", "B", "B", "A"}
	if len(seenOrder) != len(want) {
		t.Fatalf("order length mismatch: %v", seenOrder)
	}
	for i := range want {
		if seenOrder[i] != want[i] {
			t.Fatalf("order[%d] = %s, want %s (full=%v)", i, seenOrder[i], want[i], seenOrder)
		}
	}
	if sumA.FalseAccepts != 0 || sumB.FalseAccepts != 0 || sumA.OptimizationBlocked || sumB.OptimizationBlocked {
		t.Fatalf("expected zero false accepts, got A=%+v B=%+v", sumA, sumB)
	}
	if sumB.TotalDuplicateProcLaunches != 36 || len(trials) != 6 {
		t.Fatalf("unexpected totals: trials=%d dup=%d", len(trials), sumB.TotalDuplicateProcLaunches)
	}

	// Verify false-accept blocker triggers strictly when Accepted && !GroundTruthAccept.
	_, faSum, _, _, _, err := RunPairedTrials(
		ctx, 2, "t", "r", 1,
		func(_ context.Context, _ int) (TrialMeasurement, error) {
			return TrialMeasurement{Accepted: true, GroundTruthAccept: false}, nil
		},
		func(_ context.Context, _ int) (TrialMeasurement, error) {
			return TrialMeasurement{Accepted: false, GroundTruthAccept: false}, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if faSum.FalseAccepts != 2 || !faSum.OptimizationBlocked {
		t.Fatalf("expected false accept blocker triggered, got %+v", faSum)
	}
}

func TestPercentileMath(t *testing.T) {
	if got := Percentile(nil, 50); got != 0 {
		t.Fatalf("empty percentile = %v, want 0", got)
	}
	samples := []float64{100, 10, 50, 20, 90, 30, 80, 40, 70, 60}
	if got := Percentile(samples, 50); math.Abs(got-50) > 1e-9 {
		t.Fatalf("p50 = %v, want 50", got)
	}
	if got := Percentile(samples, 95); math.Abs(got-100) > 1e-9 {
		t.Fatalf("p95 = %v, want 100", got)
	}
	if got := Percentile(samples, 90); math.Abs(got-90) > 1e-9 {
		t.Fatalf("p90 = %v, want 90", got)
	}
}

func TestRunFullBenchRealGit(t *testing.T) {
	rep, err := RunFullBench(context.Background(), 2, 16, "")
	if err != nil {
		t.Fatalf("RunFullBench failed: %v", err)
	}
	if rep.OrderABCount != 1 || rep.OrderBACount != 1 {
		t.Fatalf("expected balanced 1/1 rotation, got %d/%d", rep.OrderABCount, rep.OrderBACount)
	}
	if rep.SummaryA.FalseAccepts != 0 || rep.SummaryB.FalseAccepts != 0 {
		t.Fatalf("expected zero false accepts")
	}
	if rep.MicroBench.JCSOpsPerSec <= 0 || rep.MicroBench.ManifestP50MS < 0 {
		t.Fatalf("unexpected microbench stats: %+v", rep.MicroBench)
	}
}

func TestP110AndP205BenchHardeningRegressions(t *testing.T) {
	ctx := context.Background()

	// 1. Reject pairs <= 0 and odd pairs in RunPairedTrials and RunFullBench.
	for _, bad := range []int{-5, 0, 1, 3, 5} {
		if _, _, _, _, _, err := RunPairedTrials(ctx, bad, "t", "r", 1,
			func(_ context.Context, _ int) (TrialMeasurement, error) { return TrialMeasurement{}, nil },
			func(_ context.Context, _ int) (TrialMeasurement, error) { return TrialMeasurement{}, nil },
		); err == nil {
			t.Fatalf("expected RunPairedTrials to reject pairs=%d", bad)
		}
		if _, err := RunFullBench(ctx, bad, 4, ""); err == nil {
			t.Fatalf("expected RunFullBench to reject pairs=%d", bad)
		}
	}

	// 2. FalseAccepts MUST NOT be double-counted when callback already populated it.
	_, faSum, _, _, _, err := RunPairedTrials(
		ctx, 2, "t", "r", 1,
		func(_ context.Context, _ int) (TrialMeasurement, error) {
			return TrialMeasurement{Accepted: true, GroundTruthAccept: false, FalseAccepts: 1}, nil
		},
		func(_ context.Context, _ int) (TrialMeasurement, error) {
			return TrialMeasurement{Accepted: false, GroundTruthAccept: true, FalseRejects: 1}, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if faSum.FalseAccepts != 2 {
		t.Fatalf("expected FalseAccepts=2 (no double-count), got %d", faSum.FalseAccepts)
	}

	// 3. Hardened git execution MUST NOT execute repo-local core.fsmonitor / diff.external.
	repo := t.TempDir()
	if err := initSyntheticRepo(repo, 4); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "pwned")
	// Configure malicious local hooks/fsmonitor/diff driver.
	for _, args := range [][]string{
		{"config", "core.fsmonitor", "touch " + marker},
		{"config", "diff.external", "touch " + marker},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(repo, "pkg_00", "file_0000.txt"), []byte("modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := measureGitDiffStatus(ctx, repo, 1); err != nil {
		t.Fatalf("measureGitDiffStatus failed on repo with malicious config: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("SECURITY: hardened git executed repo-local core.fsmonitor/diff.external!")
	}
}
