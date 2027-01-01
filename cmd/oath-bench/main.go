package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
)

func main() {
	pairs := flag.Int("pairs", 4, "number of paired, order-rotated (A/B, B/A) trials")
	files := flag.Int("files", 64, "number of files in synthetic Git repo when --repo is omitted")
	repo := flag.String("repo", "", "optional path to an existing Git repository")
	asJSON := flag.Bool("json", false, "emit single bounded JSON summary on stdout")
	flag.Parse()

	report, err := RunFullBench(context.Background(), *pairs, *files, *repo)
	if err != nil {
		fmt.Fprintf(os.Stderr, "oath-bench error: %v\n", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "oath-bench encode error: %v\n", err)
			os.Exit(1)
		}
		if report.SummaryA.OptimizationBlocked || report.SummaryB.OptimizationBlocked {
			os.Exit(1)
		}
		return
	}

	fmt.Printf("oath-bench (%s) pairs=%d order(A/B=%d, B/A=%d) files=%d\n",
		report.SchemaVersion, report.Pairs, report.OrderABCount, report.OrderBACount, report.MicroBench.RepoFiles)
	fmt.Printf("%-6s %8s %8s %12s %12s %10s %6s %6s\n",
		"ARM", "EXT_CMD", "DUP_PRC", "DIAG_P50_MS", "DEC_P50_MS", "DEC_P95_MS", "FA", "FR")
	for _, s := range []ArmSummary{report.MicroBench.DiffStatus1Cap, report.MicroBench.DiffStatus4Cap, report.MicroBench.DiffStatus9Cap} {
		fmt.Printf("%-6s %8d %8d %12.3f %12.3f %10.3f %6d %6d\n",
			s.Arm, s.TotalExtraAgentCommands, s.TotalDuplicateProcLaunches,
			s.FirstDiagP50MS, s.DecisionP50MS, s.DecisionP95MS, s.FalseAccepts, s.FalseRejects)
	}
	fmt.Printf("manifest p50/p95: %.3f / %.3f ms | jcs: %.1f ops/s (p50=%.1f us, p95=%.1f us)\n",
		report.MicroBench.ManifestP50MS, report.MicroBench.ManifestP95MS,
		report.MicroBench.JCSOpsPerSec, report.MicroBench.JCSCanonicalP50U, report.MicroBench.JCSCanonicalP95U)
	if report.SummaryA.OptimizationBlocked || report.SummaryB.OptimizationBlocked {
		fmt.Fprintln(os.Stderr, "oath-bench: optimization blocked due to false accepts")
		os.Exit(1)
	}
}
