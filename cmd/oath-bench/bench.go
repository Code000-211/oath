package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// TrialOrder records execution order for paired, order-rotated trials (A/B vs B/A).
type TrialOrder string

const (
	OrderAB TrialOrder = "A/B"
	OrderBA TrialOrder = "B/A"
)

// TrialMeasurement records one arm execution within a paired trial.
type TrialMeasurement struct {
	Arm                      string  `json:"arm"`
	ExtraAgentCommands       int     `json:"extra_agent_commands"`
	DuplicateProcessLaunches int     `json:"duplicate_process_launches"`
	TimeToFirstDiagnosticMS  float64 `json:"time_to_first_diagnostic_ms"`
	TimeToDecisionMS         float64 `json:"time_to_decision_ms"`
	VerifierSeconds          float64 `json:"verifier_seconds"`
	FalseAccepts             int     `json:"false_accepts"`
	FalseRejects             int     `json:"false_rejects"`
	Accepted                 bool    `json:"accepted"`
	GroundTruthAccept        bool    `json:"ground_truth_accept"`
}

// PairedTrial holds both arms for a single constant task/revision/budget pair.
type PairedTrial struct {
	PairIndex int              `json:"pair_index"`
	TaskID    string           `json:"task_id"`
	Revision  string           `json:"revision"`
	Budget    int              `json:"budget"`
	Order     TrialOrder       `json:"order"`
	A         TrialMeasurement `json:"a"`
	B         TrialMeasurement `json:"b"`
}

// ArmSummary aggregates paired metrics for one arm.
type ArmSummary struct {
	Arm                        string  `json:"arm"`
	Trials                     int     `json:"trials"`
	TotalExtraAgentCommands    int     `json:"total_extra_agent_commands"`
	TotalDuplicateProcLaunches int     `json:"total_duplicate_process_launches"`
	FirstDiagP50MS             float64 `json:"first_diag_p50_ms"`
	FirstDiagP95MS             float64 `json:"first_diag_p95_ms"`
	DecisionP50MS              float64 `json:"decision_p50_ms"`
	DecisionP95MS              float64 `json:"decision_p95_ms"`
	TotalVerifierSeconds       float64 `json:"total_verifier_seconds"`
	FalseAccepts               int     `json:"false_accepts"`
	FalseRejects               int     `json:"false_rejects"`
	OptimizationBlocked        bool    `json:"optimization_blocked"`
}

// MicroBenchResult holds real Git / manifest / JCS micro-benchmark numbers.
type MicroBenchResult struct {
	RepoFiles        int        `json:"repo_files"`
	DiffStatus1Cap   ArmSummary `json:"diff_status_1_capture"`
	DiffStatus4Cap   ArmSummary `json:"diff_status_4_captures"`
	DiffStatus9Cap   ArmSummary `json:"diff_status_9_captures"`
	ManifestP50MS    float64    `json:"manifest_p50_ms"`
	ManifestP95MS    float64    `json:"manifest_p95_ms"`
	JCSOpsPerSec     float64    `json:"jcs_ops_per_sec"`
	JCSCanonicalP50U float64    `json:"jcs_p50_us"`
	JCSCanonicalP95U float64    `json:"jcs_p95_us"`
}

// BenchReport is the single bounded JSON object emitted by oath-bench --json.
type BenchReport struct {
	SchemaVersion string           `json:"schema_version"`
	Pairs         int              `json:"pairs"`
	OrderABCount  int              `json:"order_ab_count"`
	OrderBACount  int              `json:"order_ba_count"`
	TaskID        string           `json:"task_id"`
	Revision      string           `json:"revision"`
	Budget        int              `json:"budget"`
	SummaryA      ArmSummary       `json:"summary_a"`
	SummaryB      ArmSummary       `json:"summary_b"`
	MicroBench    MicroBenchResult `json:"micro_bench"`
	GeneratedAt   time.Time        `json:"generated_at"`
}

// Percentile computes the nearest-rank percentile (0..100) over samples.
// Returns 0 for empty input.
func Percentile(samples []float64, p float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	if p <= 0 {
		cp := append([]float64(nil), samples...)
		sort.Float64s(cp)
		return cp[0]
	}
	if p >= 100 {
		cp := append([]float64(nil), samples...)
		sort.Float64s(cp)
		return cp[len(cp)-1]
	}
	cp := append([]float64(nil), samples...)
	sort.Float64s(cp)
	rank := int(math.Ceil((p / 100.0) * float64(len(cp))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(cp) {
		rank = len(cp)
	}
	return cp[rank-1]
}

// RunPairedTrials executes `pairs` paired, order-rotated (A/B, B/A, ...) trials
// while holding taskID, revision, and budget strictly constant.
func RunPairedTrials(
	ctx context.Context,
	pairs int,
	taskID, revision string,
	budget int,
	runA func(ctx context.Context, pairIdx int) (TrialMeasurement, error),
	runB func(ctx context.Context, pairIdx int) (TrialMeasurement, error),
) ([]PairedTrial, ArmSummary, ArmSummary, int, int, error) {
	if pairs <= 0 {
		return nil, ArmSummary{}, ArmSummary{}, 0, 0, fmt.Errorf("pairs must be > 0, got %d", pairs)
	}
	trials := make([]PairedTrial, 0, pairs)
	var abCount, baCount int

	for i := 0; i < pairs; i++ {
		if err := ctx.Err(); err != nil {
			return nil, ArmSummary{}, ArmSummary{}, abCount, baCount, err
		}
		var mA, mB TrialMeasurement
		var err error
		order := OrderAB
		if i%2 == 1 {
			order = OrderBA
			baCount++
			mB, err = runB(ctx, i)
			if err != nil {
				return nil, ArmSummary{}, ArmSummary{}, abCount, baCount, err
			}
			mA, err = runA(ctx, i)
			if err != nil {
				return nil, ArmSummary{}, ArmSummary{}, abCount, baCount, err
			}
		} else {
			abCount++
			mA, err = runA(ctx, i)
			if err != nil {
				return nil, ArmSummary{}, ArmSummary{}, abCount, baCount, err
			}
			mB, err = runB(ctx, i)
			if err != nil {
				return nil, ArmSummary{}, ArmSummary{}, abCount, baCount, err
			}
		}
		if mA.Accepted && !mA.GroundTruthAccept {
			mA.FalseAccepts++
		}
		if !mA.Accepted && mA.GroundTruthAccept {
			mA.FalseRejects++
		}
		if mB.Accepted && !mB.GroundTruthAccept {
			mB.FalseAccepts++
		}
		if !mB.Accepted && mB.GroundTruthAccept {
			mB.FalseRejects++
		}
		mA.Arm = "A"
		mB.Arm = "B"
		trials = append(trials, PairedTrial{
			PairIndex: i,
			TaskID:    taskID,
			Revision:  revision,
			Budget:    budget,
			Order:     order,
			A:         mA,
			B:         mB,
		})
	}

	var listA, listB []TrialMeasurement
	for _, tr := range trials {
		listA = append(listA, tr.A)
		listB = append(listB, tr.B)
	}
	return trials, summarizeArm("A", listA), summarizeArm("B", listB), abCount, baCount, nil
}

func summarizeArm(arm string, ms []TrialMeasurement) ArmSummary {
	s := ArmSummary{
		Arm:    arm,
		Trials: len(ms),
	}
	diag := make([]float64, 0, len(ms))
	dec := make([]float64, 0, len(ms))
	for _, m := range ms {
		s.TotalExtraAgentCommands += m.ExtraAgentCommands
		s.TotalDuplicateProcLaunches += m.DuplicateProcessLaunches
		s.TotalVerifierSeconds += m.VerifierSeconds
		s.FalseAccepts += m.FalseAccepts
		s.FalseRejects += m.FalseRejects
		diag = append(diag, m.TimeToFirstDiagnosticMS)
		dec = append(dec, m.TimeToDecisionMS)
	}
	s.FirstDiagP50MS = round3(Percentile(diag, 50))
	s.FirstDiagP95MS = round3(Percentile(diag, 95))
	s.DecisionP50MS = round3(Percentile(dec, 50))
	s.DecisionP95MS = round3(Percentile(dec, 95))
	s.TotalVerifierSeconds = round3(s.TotalVerifierSeconds)
	s.OptimizationBlocked = s.FalseAccepts > 0
	return s
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

// RunFullBench executes paired order-rotated real Git benchmarks (1 vs 4 captures,
// plus 9-capture baseline, manifest build latency, and JCS canonicalization).
func RunFullBench(ctx context.Context, pairs, numFiles int, repoPath string) (*BenchReport, error) {
	if pairs <= 0 {
		pairs = 4
	}
	if numFiles <= 0 {
		numFiles = 64
	}

	cleanup := func() {}
	repo := repoPath
	if repo == "" {
		tmp, err := os.MkdirTemp("", "oath-bench-repo-*")
		if err != nil {
			return nil, err
		}
		cleanup = func() { _ = os.RemoveAll(tmp) }
		repo = tmp
		if err := initSyntheticRepo(repo, numFiles); err != nil {
			cleanup()
			return nil, err
		}
	}
	defer cleanup()

	gc, err := gitplumb.New(repo)
	if err != nil {
		return nil, err
	}
	headOID, err := gc.RevParse(ctx, "HEAD")
	if err != nil {
		return nil, err
	}

	// Paired, order-rotated trial: Arm A = single capture (2 procs), Arm B = 4 repeated captures (8 procs).
	_, sumA, sumB, abCnt, baCnt, err := RunPairedTrials(
		ctx,
		pairs,
		"git-diff-status-capture",
		headOID,
		1,
		func(ctx context.Context, _ int) (TrialMeasurement, error) {
			return measureGitDiffStatus(ctx, repo, 1)
		},
		func(ctx context.Context, _ int) (TrialMeasurement, error) {
			return measureGitDiffStatus(ctx, repo, 4)
		},
	)
	if err != nil {
		return nil, err
	}

	// 9-capture reference series (matching SPEC §7 baseline layout).
	ms9 := make([]TrialMeasurement, 0, pairs)
	for i := 0; i < pairs; i++ {
		m, err := measureGitDiffStatus(ctx, repo, 9)
		if err != nil {
			return nil, err
		}
		ms9 = append(ms9, m)
	}
	sum9 := summarizeArm("9x", ms9)

	// Manifest build latency.
	manifestSamples := make([]float64, 0, pairs)
	for i := 0; i < pairs; i++ {
		t0 := time.Now()
		if _, err := gc.BuildSourceManifest(ctx, headOID, false, false); err != nil {
			return nil, err
		}
		manifestSamples = append(manifestSamples, float64(time.Since(t0).Microseconds())/1000.0)
	}

	// JCS canonicalization throughput.
	jcsSamplesUS, opsPerSec, err := measureJCSThroughput(200)
	if err != nil {
		return nil, err
	}

	return &BenchReport{
		SchemaVersion: "oath.bench/v1",
		Pairs:         pairs,
		OrderABCount:  abCnt,
		OrderBACount:  baCnt,
		TaskID:        "git-diff-status-capture",
		Revision:      headOID,
		Budget:        1,
		SummaryA:      sumA,
		SummaryB:      sumB,
		MicroBench: MicroBenchResult{
			RepoFiles:        numFiles,
			DiffStatus1Cap:   sumA,
			DiffStatus4Cap:   sumB,
			DiffStatus9Cap:   sum9,
			ManifestP50MS:    round3(Percentile(manifestSamples, 50)),
			ManifestP95MS:    round3(Percentile(manifestSamples, 95)),
			JCSOpsPerSec:     round3(opsPerSec),
			JCSCanonicalP50U: round3(Percentile(jcsSamplesUS, 50)),
			JCSCanonicalP95U: round3(Percentile(jcsSamplesUS, 95)),
		},
		GeneratedAt: time.Now().UTC(),
	}, nil
}

func measureGitDiffStatus(ctx context.Context, repo string, captures int) (TrialMeasurement, error) {
	t0 := time.Now()
	var firstDiagMS float64
	var refOut string
	for c := 0; c < captures; c++ {
		dCmd := exec.CommandContext(ctx, "git", "-C", repo, "--no-replace-objects", "diff", "--name-only")
		dOut, err := dCmd.Output()
		if err != nil {
			return TrialMeasurement{}, err
		}
		sCmd := exec.CommandContext(ctx, "git", "-C", repo, "--no-replace-objects", "status", "--short")
		sOut, err := sCmd.Output()
		if err != nil {
			return TrialMeasurement{}, err
		}
		combined := string(dOut) + "|" + string(sOut)
		if c == 0 {
			firstDiagMS = float64(time.Since(t0).Microseconds()) / 1000.0
			refOut = combined
		} else if combined != refOut {
			return TrialMeasurement{}, fmt.Errorf("inconsistent git output across captures")
		}
	}
	totalMS := float64(time.Since(t0).Microseconds()) / 1000.0
	dupProcs := 0
	if captures > 1 {
		dupProcs = (captures - 1) * 2
	}
	return TrialMeasurement{
		ExtraAgentCommands:       captures - 1,
		DuplicateProcessLaunches: dupProcs,
		TimeToFirstDiagnosticMS:  firstDiagMS,
		TimeToDecisionMS:         totalMS,
		VerifierSeconds:          totalMS / 1000.0,
		Accepted:                 true,
		GroundTruthAccept:        true,
	}, nil
}

func measureJCSThroughput(iters int) ([]float64, float64, error) {
	payload := oath.CLISummary{
		Scope:      "gate",
		Mode:       oath.ModeEnforced,
		Status:     oath.StatusEligible,
		BaseCommit: strings.Repeat("a", 40),
		Candidate:  strings.Repeat("b", 40),
		Findings: []oath.DiagnosticFinding{
			{ReasonCode: oath.ReasonOK, CaseID: "pkg::TestOne", Path: "pkg/one_test.go"},
			{ReasonCode: oath.ReasonOK, CaseID: "pkg::TestTwo", Path: "pkg/two_test.go"},
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	samples := make([]float64, 0, iters)
	startAll := time.Now()
	for i := 0; i < iters; i++ {
		t0 := time.Now()
		if _, err := receipt.CanonicalizeJSON(raw); err != nil {
			return nil, 0, err
		}
		if _, err := receipt.SHA256Canonical(&payload); err != nil {
			return nil, 0, err
		}
		samples = append(samples, float64(time.Since(t0).Nanoseconds())/1000.0)
	}
	elapsedSec := time.Since(startAll).Seconds()
	ops := 0.0
	if elapsedSec > 0 {
		ops = float64(iters) / elapsedSec
	}
	return samples, ops, nil
}

func initSyntheticRepo(dir string, numFiles int) error {
	run := func(args ...string) error {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=oath-bench",
			"GIT_AUTHOR_EMAIL=bench@local",
			"GIT_COMMITTER_NAME=oath-bench",
			"GIT_COMMITTER_EMAIL=bench@local",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("git %v: %w: %s", args, err, string(out))
		}
		return nil
	}
	if err := run("init", "-b", "main"); err != nil {
		return err
	}
	for i := 0; i < numFiles; i++ {
		sub := filepath.Join(dir, fmt.Sprintf("pkg_%02d", i%8))
		if err := os.MkdirAll(sub, 0o755); err != nil {
			return err
		}
		name := filepath.Join(sub, fmt.Sprintf("file_%04d.txt", i))
		if err := os.WriteFile(name, []byte(fmt.Sprintf("oath benchmark file %d\n", i)), 0o644); err != nil {
			return err
		}
	}
	if err := run("add", "."); err != nil {
		return err
	}
	return run("commit", "-m", "synthetic benchmark baseline")
}
