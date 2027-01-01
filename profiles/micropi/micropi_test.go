package micropi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/spec"
	"github.com/Code000-211/oath/pkg/oath"
	formaldesign "github.com/Code000-211/oath/profiles/formal-design"
)

func sampleGraph(graphID, rev, stmt string) *spec.ContractGraph {
	return &spec.ContractGraph{
		SchemaVersion: spec.SchemaVersionSpecChange,
		ProjectID:     "proj-upi",
		GraphID:       graphID,
		Revision:      rev,
		Nodes: []spec.Node{
			{ID: "leaf-1", Type: spec.NodeFormalLeaf, Statement: stmt},
		},
	}
}

func TestFormalWorkflowSession_R53_R54_FreezeReview(t *testing.T) {
	dir := t.TempDir()
	sessionPath := filepath.Join(dir, "session.json")

	g1 := sampleGraph("graph-a", "rev-1", "original invariant")
	s, err := NewFormalWorkflowSession("obj-1", "graph-a", true, g1)
	if err != nil {
		t.Fatalf("NewFormalWorkflowSession failed: %v", err)
	}

	// Trigger automatic post-implementation verification at most ONCE per active revision (R53).
	fired, err := s.TriggerPostImplVerify()
	if err != nil || !fired {
		t.Fatalf("first trigger should fire: fired=%v err=%v", fired, err)
	}
	fired2, err := s.TriggerPostImplVerify()
	if err != nil || fired2 {
		t.Fatalf("second trigger for same revision must NOT fire: fired=%v err=%v", fired2, err)
	}

	// Free-text revision preserves FormalDesignOrigin & FrozenRevision while advancing DraftRevision (R53, R54).
	g2 := sampleGraph("graph-a", "rev-2", "refined invariant")
	if err := s.ReviseFreeText(g2); err != nil {
		t.Fatalf("ReviseFreeText failed: %v", err)
	}
	if !s.FormalDesignOrigin || s.FrozenRevision != "rev-1" || s.DraftRevision != "rev-2" {
		t.Fatalf("origin/frozen corrupted: %+v", s)
	}

	// Resume, delegate, mode switch, save & reload preserve FormalDesignOrigin, FrozenRevision, AutoVerifyTriggeredRev.
	s.Resume()
	s.Delegate("peer-alpha")
	s.SwitchMode("strict")
	if err := s.SaveAtomic(sessionPath); err != nil {
		t.Fatalf("SaveAtomic failed: %v", err)
	}
	reloaded, err := ReloadSession(sessionPath)
	if err != nil {
		t.Fatalf("ReloadSession failed: %v", err)
	}
	if !reloaded.FormalDesignOrigin || reloaded.FrozenRevision != "rev-1" || reloaded.DraftRevision != "rev-2" || reloaded.AutoVerifyTriggeredRev != "rev-1" {
		t.Fatalf("reloaded session lost state: %+v", reloaded)
	}

	// Symlink path MUST be rejected.
	symPath := filepath.Join(dir, "session-sym.json")
	if err := os.Symlink(sessionPath, symPath); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}
	if _, err := ReloadSession(symPath); err == nil {
		t.Fatalf("ReloadSession must reject symlinks")
	}

	// R54: Late answer for draft A (rev-1) rejected from binding to draft B (rev-2) after verification ends!
	reloaded.CompleteVerification()
	err = reloaded.SubmitBoundAnswer(BoundAnswer{
		ObjectiveID:     reloaded.ObjectiveID,
		GraphID:         reloaded.GraphID,
		Revision:        "rev-1",
		DependentDigest: reloaded.FrozenDependentDigest,
		Kind:            "backtranslation",
		Payload:         "stale answer from draft A",
	})
	if err == nil {
		t.Fatalf("late answer for draft A must be strictly rejected from binding to draft B")
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) || ge.Status != oath.StatusStale {
		t.Fatalf("expected StatusStale, got %v", err)
	}

	// Valid answer for current draft B succeeds.
	if err := reloaded.SubmitBoundAnswer(BoundAnswer{
		ObjectiveID:     reloaded.ObjectiveID,
		GraphID:         reloaded.GraphID,
		Revision:        "rev-2",
		DependentDigest: reloaded.DraftDependentDigest,
		Kind:            "solver",
		Payload:         "unsat",
	}); err != nil {
		t.Fatalf("valid bound answer failed: %v", err)
	}

	// R54: Missing UI grants zero approval & Freeze-Review §4 R06/R16 stale/missing stored eval blocks plan approval.
	if ok, gaps := reloaded.CanApprovePlan(false); ok || len(gaps) == 0 {
		t.Fatalf("missing UI and missing stored eval must block approval")
	}
	reloaded.RecordStoredEvaluation("rev-1", true, nil)
	if ok, _ := reloaded.CanApprovePlan(true); ok {
		t.Fatalf("stale stored eval (rev-1 vs rev-2) must block plan approval")
	}

	// P1-15: FreezeDraftForApproval fails while VerificationActive, succeeds once ended with passing draft eval.
	reloaded.VerificationActive = true
	reloaded.RecordStoredEvaluation("rev-2", true, nil)
	if err := reloaded.FreezeDraftForApproval(); err == nil {
		t.Fatalf("FreezeDraftForApproval must fail while VerificationActive")
	}
	reloaded.CompleteVerification()
	if err := reloaded.FreezeDraftForApproval(); err != nil {
		t.Fatalf("FreezeDraftForApproval should succeed after verification completes with passing rev-2 eval: %v", err)
	}
	if ok, gaps := reloaded.CanApprovePlan(true); !ok || len(gaps) != 0 {
		t.Fatalf("plan should be approvable after FreezeDraftForApproval: ok=%v gaps=%+v", ok, gaps)
	}

	// P1-15: ReloadSession detects tampered graph digest.
	tamperedRaw, err := os.ReadFile(sessionPath)
	if err != nil {
		t.Fatal(err)
	}
	tamperedRaw = []byte(replaceOnce(string(tamperedRaw), reloaded.FrozenDependentDigest, "0000000000000000000000000000000000000000000000000000000000000000"))
	badDigestPath := filepath.Join(dir, "bad-digest.json")
	if err := os.WriteFile(badDigestPath, tamperedRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReloadSession(badDigestPath); err == nil {
		t.Fatalf("ReloadSession must reject tampered frozen_dependent_digest")
	}

	// R54: Disabling optional auditor or removing µPi leaves protected obligations 100% unchanged.
	baseObs, err := formaldesign.DeriveObligations(g1)
	if err != nil {
		t.Fatalf("DeriveObligations failed: %v", err)
	}
	reloaded.OptionalAuditorEnabled = false
	reloaded.MicroPiPresent = false
	eff := reloaded.EffectiveProtectedObligations(baseObs)
	if len(eff) != len(baseObs) {
		t.Fatalf("protected obligations changed when auditor/µPi disabled")
	}

	// R53: Starting a new objective spawns a completely separate fresh graph.
	gNew := sampleGraph("graph-b", "rev-1", "different objective")
	sNew, err := reloaded.StartNewObjective("obj-2", "graph-b", gNew)
	if err != nil {
		t.Fatalf("StartNewObjective failed: %v", err)
	}
	if sNew.GraphID == reloaded.GraphID || sNew.ObjectiveID == reloaded.ObjectiveID || sNew.AutoVerifyTriggeredRev != "" {
		t.Fatalf("new objective did not spawn clean separate graph: %+v", sNew)
	}
}

func TestVerifyController_R56_R57_R60(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	graphPath := filepath.Join(dir, "graph.json")
	ctrl := NewVerifyController(reportPath, graphPath)

	// Verify PersistState executes ALL file I/O strictly OFF c.mu (concurrent ToolStatus/SlashStatus never deadlock).
	ioStarted := make(chan struct{})
	releaseIO := make(chan struct{})
	ctrl.onBeforePersistIO = func() {
		close(ioStarted)
		<-releaseIO
	}

	g := sampleGraph("g1", "rev-1", "stmt")
	startRev := ctrl.ActiveRevision()
	var wg sync.WaitGroup
	var written1 bool
	var err1 error
	wg.Add(1)
	go func() {
		defer wg.Done()
		written1, err1 = ctrl.PersistState(StoredProjection{
			Revision:     startRev,
			Status:       "ci_pending",
			CIPending:    true,
			ValidResults: map[string]string{"leaf-1": "pass"},
		}, g)
	}()

	<-ioStarted
	// While persist I/O is blocked, ToolStatus(), SlashStatus(), and AdvanceRevision() MUST return immediately!
	ts := ctrl.ToolStatus()
	ss := ctrl.SlashStatus()
	if ts.Status != ss.Status || ts.Revision != ss.Revision {
		t.Fatalf("ToolStatus and SlashStatus diverged: %+v vs %+v", ts, ss)
	}
	// Advance revision to 1 so the in-flight rev-0 write becomes stale and MUST be discarded!
	rev2 := ctrl.AdvanceRevision()
	if rev2 != 1 {
		t.Fatalf("expected revision 1, got %d", rev2)
	}
	close(releaseIO)
	wg.Wait()
	if err1 != nil {
		t.Fatalf("PersistState err: %v", err1)
	}
	if written1 {
		t.Fatalf("stale rev-0 write should have been discarded after AdvanceRevision")
	}

	// P0-28 Regression: persistMu ensures concurrent G1(rev1) paused before write + G2(rev2) writing rev2
	// NEVER leaves stale rev1 on disk!
	ctrl2 := NewVerifyController(filepath.Join(dir, "race-report.json"), filepath.Join(dir, "race-graph.json"))
	r1 := ctrl2.AdvanceRevision()
	g1Started := make(chan struct{})
	g1Release := make(chan struct{})
	ctrl2.onBeforePersistIO = func() {
		close(g1Started)
		<-g1Release
	}
	var wgRace sync.WaitGroup
	var staleWritten bool
	var staleErr error
	wgRace.Add(1)
	go func() {
		defer wgRace.Done()
		staleWritten, staleErr = ctrl2.PersistState(StoredProjection{
			Revision:     r1,
			Status:       "stale",
			ValidResults: map[string]string{"k": "rev1"},
		}, g)
	}()
	<-g1Started
	ctrl2.onBeforePersistIO = nil
	r2 := ctrl2.AdvanceRevision()
	okR2, errR2 := ctrl2.PersistState(StoredProjection{
		Revision:     r2,
		Status:       "passed",
		ValidResults: map[string]string{"k": "rev2"},
	}, g)
	if errR2 != nil || !okR2 {
		t.Fatalf("rev2 PersistState failed: ok=%v err=%v", okR2, errR2)
	}
	close(g1Release)
	wgRace.Wait()
	if staleErr != nil || staleWritten {
		t.Fatalf("stale rev1 write must be rejected: written=%v err=%v", staleWritten, staleErr)
	}
	if got := ctrl2.ToolStatus().Revision; got != r2 {
		t.Fatalf("in-memory projection revision corrupted: got %d want %d", got, r2)
	}
	diskBytes, err := os.ReadFile(filepath.Join(dir, "race-report.json"))
	if err != nil {
		t.Fatalf("read race-report.json: %v", err)
	}
	if !containsSubstr(string(diskBytes), `"revision":2`) {
		t.Fatalf("disk report overwritten with stale revision: %s", string(diskBytes))
	}

	// Now persist rev 1 cleanly (exact match with activeRevision; future rev 2 must be rejected!).
	ctrl.onBeforePersistIO = nil
	if writtenFuture, err := ctrl.PersistState(StoredProjection{
		Revision:     rev2 + 1,
		Status:       "passed",
		ValidResults: map[string]string{"leaf-1": "pass"},
	}, g); err != nil || writtenFuture {
		t.Fatalf("PersistState must reject future revision mismatch (never overwrite activeRevision): written=%v err=%v", writtenFuture, err)
	}
	if ctrl.ActiveRevision() != rev2 {
		t.Fatalf("PersistState must never mutate activeRevision: got %d, want %d", ctrl.ActiveRevision(), rev2)
	}
	written2, err := ctrl.PersistState(StoredProjection{
		Revision:     rev2,
		Status:       "ci_pending",
		CIPending:    true,
		ValidResults: map[string]string{"leaf-1": "pass"},
	}, g)
	if err != nil || !written2 {
		t.Fatalf("PersistState rev 1 failed: written=%v err=%v", written2, err)
	}

	// Unified projection check & ci_pending immediate termination (R57).
	if term, act := ctrl.TerminateIfCIPending(); !term || act != "terminate_local_pass" {
		t.Fatalf("expected terminate_local_pass on ci_pending, got %v %q", term, act)
	}
	if ctrl.ToolStatus().CIPending != ctrl.SlashStatus().CIPending {
		t.Fatalf("ToolStatus/SlashStatus mismatch")
	}

	// ResumeVerify preserves valid results & audit history on resume, resets valid results only on explicitFresh while retaining history (R57).
	att1, err := ctrl.ResumeVerify(false)
	if err != nil {
		t.Fatalf("ResumeVerify(false) failed: %v", err)
	}
	if att1.ValidResults["leaf-1"] != "pass" || len(att1.AuditHistory) != 1 {
		t.Fatalf("manual/auto resume must preserve valid results and history: %+v", att1)
	}
	att2, err := ctrl.ResumeVerify(true)
	if err != nil {
		t.Fatalf("ResumeVerify(true) failed: %v", err)
	}
	if len(att2.ValidResults) != 0 || len(att2.AuditHistory) != 2 {
		t.Fatalf("explicit fresh attempt must clear cached results while retaining prior history: %+v", att2)
	}

	// R56: CanShareBlindReconstruction requires complete AND exact match on every parameter.
	base := CaptureParams{
		Complete:            true,
		ExplicitBase:        "abc123",
		FullContentDigest:   "dig-full",
		RevisionIdentity:    "rev-2",
		Reader:              "reader-1",
		Prompt:              "blind-diff-v1",
		ContextRestrictions: []string{"no_solution"},
		IsolationTier:       oath.Tier2,
		ReviewPurpose:       "retrace",
	}
	if !CanShareBlindReconstruction(base, base) {
		t.Fatalf("identical complete CaptureParams must share reconstruction")
	}
	incomplete := base
	incomplete.Complete = false
	if CanShareBlindReconstruction(base, incomplete) {
		t.Fatalf("incomplete reconstruction must not be shared")
	}
	diffPurpose := base
	diffPurpose.ReviewPurpose = "other"
	if CanShareBlindReconstruction(base, diffPurpose) {
		t.Fatalf("mismatched review purpose must not share reconstruction")
	}
	diffTier := base
	diffTier.IsolationTier = oath.Tier1
	if CanShareBlindReconstruction(base, diffTier) {
		t.Fatalf("mismatched isolation tier must not share reconstruction")
	}

	// P2-06: ContextRestrictions compared as canonical sorted set & must be non-empty.
	reordered := base
	base.ContextRestrictions = []string{"b", "a"}
	reordered.ContextRestrictions = []string{"a", "b", "a"}
	if !CanShareBlindReconstruction(base, reordered) {
		t.Fatalf("canonical set-equal ContextRestrictions should share")
	}
	emptyRes := base
	emptyRes.ContextRestrictions = nil
	if CanShareBlindReconstruction(emptyRes, emptyRes) {
		t.Fatalf("empty ContextRestrictions must NOT share blind reconstruction")
	}

	// Auditor votes never convert into trusted test results (R56).
	if _, err := ConvertAuditorVoteToTestResult(AuditorVote{AuditorID: "a1", Vote: "approve", CaseID: "c1"}); err == nil {
		t.Fatalf("auditor votes must never convert into trusted test results")
	}
	_ = time.Second
}

func replaceOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestSpecCoverageReconciler_R58_R59(t *testing.T) {
	direct := make([]string, ExpectedDirectGoFixtureCount)
	directMap := make(map[string]bool, ExpectedDirectGoFixtureCount)
	for i := 0; i < ExpectedDirectGoFixtureCount; i++ {
		name := fmt.Sprintf("direct-fx-%02d", i)
		direct[i] = name
		directMap[name] = true
	}
	hub := []string{
		"hub-incident-post-fix",
		"hub-bug-a",
		"hub-bug-b",
		"hub-f5-reporter-blocked",
	}
	hubMap := make(map[string]bool, len(hub))
	for _, name := range hub {
		hubMap[name] = true
	}
	gateRec := []string{"gate-record-approve"}
	gateRecMap := map[string]bool{"gate-record-approve": true}

	// Real filesystem scanner counts genuine *_test.go reads and remains at ScanCount == 1 across partial + full (R58).
	scanDir := t.TempDir()
	for i := 0; i < 6; i++ {
		if err := os.WriteFile(filepath.Join(scanDir, fmt.Sprintf("spec_%02d_test.go", i)), []byte(fmt.Sprintf("package demo\n// test file %d\n", i)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	scanner := NewStaticIndexScanner()
	idx, err := scanner.ScanDir(scanDir, []string{"claim-1"}, []string{"sub-1"}, direct, hub, gateRec)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if idx.FilesScanned != 6 || scanner.FilesRead() != 6 || scanner.ScanCount() != 1 || idx.ScannedFilesDigest == "" {
		t.Fatalf("expected real scan of 6 *_test.go files with scanCount=1: idx=%+v reads=%d scans=%d", idx, scanner.FilesRead(), scanner.ScanCount())
	}
	rec, err := NewSpecCoverageReconcilerWithScanner(idx, scanner)
	if err != nil {
		t.Fatalf("NewSpecCoverageReconcilerWithScanner failed: %v", err)
	}

	fullCatalog := DynamicCatalog{
		RunID:                    "run-1",
		Purpose:                  PurposeSpecCovPartial,
		OuterTestPassed:          true,
		ObservedSubtests:         map[string]bool{"sub-1": true},
		ClaimMappings:            map[string]string{"claim-1": "sub-1"},
		DirectFixtureResults:     directMap,
		HubBehavioralResults:     hubMap,
		GateRecordRuntimeResults: gateRecMap,
	}

	// R58: Partial run passes locally but NEVER discharges SPEC_COV_FULL_SUITE=1 reconciliation!
	pRep, err := rec.ReconcilePartial(fullCatalog)
	if err != nil || !pRep.Passed || pRep.DischargesFullSuite {
		t.Fatalf("partial reconcile must pass without discharging full suite: %+v err=%v", pRep, err)
	}
	if _, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, fullCatalog); err == nil {
		t.Fatalf("partial purpose must NEVER satisfy full SPEC_COV_FULL_SUITE=1 reconciliation")
	}

	// Full run succeeds and shares the EXACT same StaticSpecIndex (real scanner ScanCount stays 1 and FilesRead stays 6!).
	fullCatalog.Purpose = PurposeSpecCovFull
	fullCatalog.RunID = "run-2"
	fRep, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, fullCatalog)
	if err != nil || !fRep.Passed || !fRep.DischargesFullSuite {
		t.Fatalf("full reconcile failed: %+v err=%v", fRep, err)
	}
	if fRep.SharedStaticIndexDigest != pRep.SharedStaticIndexDigest || rec.StaticScanCount() != 1 || scanner.FilesRead() != 6 {
		t.Fatalf("static index was not shared without duplicate scan: count=%d reads=%d", rec.StaticScanCount(), scanner.FilesRead())
	}

	// R59 Freeze-Review §4 negative condition (1): Missing required claim mapping blocks even with green outer Go test!
	missingClaim := fullCatalog
	missingClaim.ClaimMappings = map[string]string{}
	repClaim, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, missingClaim)
	if err != nil || repClaim.Passed || repClaim.ReasonCode != ReasonRequiredClaimMappingMissing {
		t.Fatalf("missing claim mapping must block with green outer test: %+v err=%v", repClaim, err)
	}

	// R59 Freeze-Review §4 negative condition (2a): Missing direct Go fixture blocks even with green outer Go test!
	missingDirect := make(map[string]bool, len(directMap)-1)
	for k, v := range directMap {
		if k == "direct-fx-00" {
			continue
		}
		missingDirect[k] = v
	}
	missingFx := fullCatalog
	missingFx.DirectFixtureResults = missingDirect
	repFx, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, missingFx)
	if err != nil || repFx.Passed || repFx.ReasonCode != ReasonRequiredFixtureMissing {
		t.Fatalf("missing direct fixture must block with green outer test: %+v err=%v", repFx, err)
	}

	// R59 negative condition (2b): Missing one of the 4 Hub behavioral fixtures blocks!
	missingHub := make(map[string]bool, len(hubMap)-1)
	for k, v := range hubMap {
		if k == "hub-bug-a" {
			continue
		}
		missingHub[k] = v
	}
	missingHubCat := fullCatalog
	missingHubCat.HubBehavioralResults = missingHub
	repHub, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, missingHubCat)
	if err != nil || repHub.Passed || repHub.ReasonCode != ReasonRequiredFixtureMissing || len(repHub.MissingHubFixtures) != 1 {
		t.Fatalf("missing Hub behavioral fixture must block: %+v err=%v", repHub, err)
	}

	// R59 negative condition (2c): Missing gate-record-approve runtime persistence fixture blocks!
	missingGateCat := fullCatalog
	missingGateCat.GateRecordRuntimeResults = map[string]bool{}
	repGate, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, missingGateCat)
	if err != nil || repGate.Passed || repGate.ReasonCode != ReasonRequiredFixtureMissing || len(repGate.MissingGateRecordFixtures) != 1 {
		t.Fatalf("missing gate-record-approve runtime fixture must block: %+v err=%v", repGate, err)
	}

	// P1-16: Duplicate/empty/cross-bucket fixture lists MUST fail count/disjointness checks AFTER deduplication.
	dupDirect := make([]string, ExpectedDirectGoFixtureCount)
	for i := range dupDirect {
		dupDirect[i] = "same-fx"
	}
	if _, err := BuildStaticSpecIndex(10, []string{"c1"}, []string{"s1"}, dupDirect, hub, gateRec); err == nil {
		t.Fatalf("duplicate direct fixtures must fail count check after dedup")
	}
	emptyDirect := make([]string, ExpectedDirectGoFixtureCount)
	if _, err := BuildStaticSpecIndex(10, []string{"c1"}, []string{"s1"}, emptyDirect, hub, gateRec); err == nil {
		t.Fatalf("empty direct fixtures must fail count check after dedup")
	}
	if _, err := BuildStaticSpecIndex(0, []string{"c1"}, []string{"s1"}, direct, hub, gateRec); err == nil {
		t.Fatalf("fileCount == 0 must be rejected")
	}
	if _, err := BuildStaticSpecIndex(10, nil, []string{"s1"}, direct, hub, gateRec); err == nil {
		t.Fatalf("empty claims must be rejected")
	}
	if _, err := BuildStaticSpecIndex(10, []string{"c1"}, []string{"s1"}, direct, hub, []string{"hub-bug-a"}); err == nil {
		t.Fatalf("cross-bucket duplicate fixture between Hub and gate-record must be rejected")
	}
	// Symlink inside scan directory must be rejected fail-closed!
	symDir := t.TempDir()
	if err := os.Symlink(filepath.Join(scanDir, "spec_00_test.go"), filepath.Join(symDir, "link_test.go")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStaticIndexScanner().ScanDir(symDir, []string{"c1"}, []string{"s1"}, direct, hub, gateRec); err == nil {
		t.Fatalf("symlink inside scanDir must be rejected")
	}

	// P1-16: StaticIndex() returns a deep copy including RequiredGateRecordFixtures.
	snap := rec.StaticIndex()
	snap.RequiredClaims[0] = "MUTATED"
	snap.RequiredGateRecordFixtures[0] = "MUTATED"
	if rec.StaticIndex().RequiredClaims[0] == "MUTATED" || rec.StaticIndex().RequiredGateRecordFixtures[0] == "MUTATED" {
		t.Fatalf("StaticIndex() leaked mutable internal slice")
	}

	// P2-07: Multi-subtest claim mappings require ALL mapped subtests to pass.
	multiCat := fullCatalog
	multiCat.ClaimMappings = nil
	multiCat.ObservedSubtests = map[string]bool{"sub-1": true, "sub-a": true, "sub-b": false}
	multiCat.MultiClaimMappings = map[string][]string{"claim-1": {"sub-a", "sub-b"}}
	repMultiFail, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, multiCat)
	if err != nil || repMultiFail.Passed || repMultiFail.ReasonCode != ReasonRequiredClaimMappingMissing {
		t.Fatalf("multi-claim mapping with one failing subtest must block: %+v err=%v", repMultiFail, err)
	}
	multiCat.ObservedSubtests["sub-b"] = true
	repMultiOK, err := rec.ReconcileFull(map[string]string{"SPEC_COV_FULL_SUITE": "1"}, multiCat)
	if err != nil || !repMultiOK.Passed {
		t.Fatalf("multi-claim mapping with all subtests passing should pass: %+v err=%v", repMultiOK, err)
	}
}
