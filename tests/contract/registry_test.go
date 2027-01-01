package contract_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Code000-211/oath/internal/receipt"
)

type scenarioCatalog struct {
	SchemaVersion  string     `json:"schema_version"`
	SpecSource     string     `json:"spec_source"`
	SpecVersion    string     `json:"spec_version"`
	TotalScenarios int        `json:"total_scenarios"`
	CoreScenarios  int        `json:"core_scenarios"`
	Scenarios      []scenario `json:"scenarios"`
}

type scenario struct {
	ID                  string   `json:"id"`
	SpecLine            int      `json:"spec_line"`
	Gate                string   `json:"gate"`
	CoreRequired        bool     `json:"core_required"`
	Scenario            string   `json:"scenario"`
	RequiredObservation string   `json:"required_observation"`
	RequiredSubchecks   []string `json:"required_subchecks,omitempty"`
}

type scenarioTracker struct {
	mu           sync.Mutex
	catalog      scenarioCatalog
	byID         map[string]scenario
	observations map[string][]string
	subchecks    map[string]map[string]string
	failed       map[string]bool
	failedSub    map[string]map[string]bool
}

var (
	globalTrackerOnce sync.Once
	globalTracker     *scenarioTracker
	globalTrackerErr  error
)

func loadTracker() (*scenarioTracker, error) {
	globalTrackerOnce.Do(func() {
		path := filepath.Join("scenarios.json")
		raw, err := os.ReadFile(path)
		if err != nil {
			globalTrackerErr = fmt.Errorf("read %s: %w", path, err)
			return
		}
		var cat scenarioCatalog
		if err := receipt.DecodeStrictJSON(raw, &cat); err != nil {
			globalTrackerErr = fmt.Errorf("decode %s: %w", path, err)
			return
		}
		byID := make(map[string]scenario, len(cat.Scenarios))
		for _, s := range cat.Scenarios {
			byID[s.ID] = s
		}
		globalTracker = &scenarioTracker{
			catalog:      cat,
			byID:         byID,
			observations: make(map[string][]string),
			subchecks:    make(map[string]map[string]string),
			failed:       make(map[string]bool),
			failedSub:    make(map[string]map[string]bool),
		}
	})
	return globalTracker, globalTrackerErr
}

// RecordScenario records a real executed observation for a normative scenario ID (R01-R64).
// It registers a t.Cleanup hook so only passing subtests count as passing observations (R19).
func RecordScenario(t *testing.T, id string, subObservation string) {
	t.Helper()
	tr, err := loadTracker()
	if err != nil {
		t.Fatalf("load scenario registry: %v", err)
	}
	if _, ok := tr.byID[id]; !ok {
		t.Fatalf("unknown scenario ID %q (not in scenarios.json)", id)
	}
	if strings.TrimSpace(subObservation) == "" {
		t.Fatalf("scenario %s recorded empty sub-observation", id)
	}

	t.Cleanup(func() {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		if t.Failed() || t.Skipped() {
			tr.failed[id] = true
			return
		}
		tr.observations[id] = append(tr.observations[id], subObservation)
	})
}

// RecordSubcheck records a real executed observation for a declared required_subcheck
// under scenario ID (R19). Unknown subchecks fail immediately, and only passing non-skipped
// tests satisfy the declared subcheck in TestMain completeness verification.
func RecordSubcheck(t *testing.T, id, subcheck, detail string) {
	t.Helper()
	tr, err := loadTracker()
	if err != nil {
		t.Fatalf("load scenario registry: %v", err)
	}
	sc, ok := tr.byID[id]
	if !ok {
		t.Fatalf("unknown scenario ID %q (not in scenarios.json)", id)
	}
	declared := false
	for _, req := range sc.RequiredSubchecks {
		if req == subcheck {
			declared = true
			break
		}
	}
	if !declared {
		t.Fatalf("scenario %s subcheck %q is not declared in scenarios.json required_subchecks=%v", id, subcheck, sc.RequiredSubchecks)
	}
	if strings.TrimSpace(detail) == "" {
		t.Fatalf("scenario %s subcheck %q recorded empty detail", id, subcheck)
	}

	t.Cleanup(func() {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		if t.Failed() || t.Skipped() {
			if tr.failedSub[id] == nil {
				tr.failedSub[id] = make(map[string]bool)
			}
			tr.failedSub[id][subcheck] = true
			tr.failed[id] = true
			return
		}
		if tr.subchecks[id] == nil {
			tr.subchecks[id] = make(map[string]string)
		}
		tr.subchecks[id][subcheck] = detail
	})
}

func validateCatalog(cat scenarioCatalog) error {
	if cat.SchemaVersion != "oath.scenarios/v1" {
		return fmt.Errorf("unexpected schema_version %q", cat.SchemaVersion)
	}
	if len(cat.Scenarios) != 64 || cat.TotalScenarios != 64 {
		return fmt.Errorf("expected 64 total scenarios, got total=%d len=%d", cat.TotalScenarios, len(cat.Scenarios))
	}
	coreCount := 0
	for i, s := range cat.Scenarios {
		wantID := fmt.Sprintf("R%02d", i+1)
		if s.ID != wantID {
			return fmt.Errorf("scenario[%d] ID=%q, want sequential %q", i, s.ID, wantID)
		}
		if strings.TrimSpace(s.Scenario) == "" {
			return fmt.Errorf("scenario %s has empty description", s.ID)
		}
		if strings.TrimSpace(s.RequiredObservation) == "" {
			return fmt.Errorf("scenario %s has empty required_observation", s.ID)
		}
		if strings.TrimSpace(s.Gate) == "" {
			return fmt.Errorf("scenario %s has empty gate", s.ID)
		}
		seenSub := make(map[string]bool, len(s.RequiredSubchecks))
		for _, sub := range s.RequiredSubchecks {
			if strings.TrimSpace(sub) == "" {
				return fmt.Errorf("scenario %s has empty required_subcheck", s.ID)
			}
			if seenSub[sub] {
				return fmt.Errorf("scenario %s has duplicate required_subcheck %q", s.ID, sub)
			}
			seenSub[sub] = true
		}
		if s.CoreRequired {
			coreCount++
		}
	}
	if coreCount != 38 || cat.CoreScenarios != 38 {
		return fmt.Errorf("expected 38 Core scenarios, got header=%d actual=%d", cat.CoreScenarios, coreCount)
	}
	return nil
}

func TestScenarioRegistryValid(t *testing.T) {
	tr, err := loadTracker()
	if err != nil {
		t.Fatalf("load tracker: %v", err)
	}
	if err := validateCatalog(tr.catalog); err != nil {
		t.Fatalf("invalid scenarios.json: %v", err)
	}
	RecordScenario(t, "R19", "registry loaded 64 sequential scenarios (38 Core) and enforces runtime scenario + required_subcheck completeness")
}

func TestMain(m *testing.M) {
	flag.Parse()
	exitCode := m.Run()

	tr, err := loadTracker()
	if err != nil {
		fmt.Fprintf(os.Stderr, "oath contract registry error: %v\n", err)
		os.Exit(1)
	}
	if err := validateCatalog(tr.catalog); err != nil {
		fmt.Fprintf(os.Stderr, "oath contract catalog invalid: %v\n", err)
		os.Exit(1)
	}

	runFilter := ""
	if f := flag.Lookup("test.run"); f != nil {
		runFilter = f.Value.String()
	}
	forceFull := os.Getenv("OATH_CHECK_FULL_CONTRACT") == "1"

	// Enforce ALL 64/64 scenarios (38 Core + 26 Phase 3/4) AND every declared required_subcheck
	// when running full suite or explicitly requested.
	if exitCode == 0 && (runFilter == "" || forceFull) {
		tr.mu.Lock()
		var missing, failed, missingSubs []string
		executed := 0
		coreExecuted := 0
		coreTotal := 0
		totalSubchecks := 0
		passedSubchecks := 0
		total := len(tr.catalog.Scenarios)
		for _, s := range tr.catalog.Scenarios {
			if s.CoreRequired {
				coreTotal++
			}
			totalSubchecks += len(s.RequiredSubchecks)
			if tr.failed[s.ID] {
				failed = append(failed, s.ID)
				continue
			}
			if len(tr.observations[s.ID]) == 0 {
				missing = append(missing, s.ID)
				continue
			}
			allSubOK := true
			for _, sub := range s.RequiredSubchecks {
				if tr.failedSub[s.ID][sub] || tr.subchecks[s.ID][sub] == "" {
					missingSubs = append(missingSubs, fmt.Sprintf("%s.%s", s.ID, sub))
					allSubOK = false
				} else {
					passedSubchecks++
				}
			}
			if !allSubOK {
				continue
			}
			executed++
			if s.CoreRequired {
				coreExecuted++
			}
		}
		tr.mu.Unlock()

		sort.Strings(missing)
		sort.Strings(failed)
		sort.Strings(missingSubs)
		if len(missing) > 0 || len(failed) > 0 || len(missingSubs) > 0 || executed != total {
			fmt.Fprintf(os.Stderr,
				"R19 FULL CONTRACT COMPLETENESS FAILED: executed=%d/%d scenarios (%d/%d Core), subchecks=%d/%d\n  missing: %v\n  failed:  %v\n  missing_subchecks: %v\n",
				executed, total, coreExecuted, coreTotal, passedSubchecks, totalSubchecks, missing, failed, missingSubs)
			os.Exit(1)
		}
		phase34Executed := executed - coreExecuted
		fmt.Fprintf(os.Stdout, "R19 FULL CONTRACT COMPLETENESS PASSED: %d/%d scenarios (%d Core + %d Phase 3/4) and %d/%d required subchecks executed with passing observations\n",
			executed, total, coreExecuted, phase34Executed, passedSubchecks, totalSubchecks)
	}

	os.Exit(exitCode)
}
