package contract_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/gate"
	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	testProjectID = "github.com/example/oath-contract"
	testTargetRef = "refs/heads/main"
	testSalt      = "salt-core-contract-v1"
	testProfile   = "go-core"
	testVerifier  = "gotest-tier2"
	testGroup     = "grp-main"
	testPlatform  = runtime.GOOS + "/" + runtime.GOARCH
)

type testEnv struct {
	t            *testing.T
	repoDir      string
	git          *gitplumb.Client
	polEngine    *policy.Engine
	receiptSvc   *receipt.Service
	reviewStore  *review.Store
	resolver     *review.Resolver
	evaluator    *gate.Evaluator
	pol          *oath.Policy
	verifierPub  ed25519.PublicKey
	verifierPriv ed25519.PrivateKey
	verifierLine string
	verifierID   oath.SignerIdentity
	agentPub     ed25519.PublicKey
	agentPriv    ed25519.PrivateKey
	agentLine    string
	agentID      oath.SignerIdentity
	maintPub     ed25519.PublicKey
	maintPriv    ed25519.PrivateKey
	maintLine    string
	maintID      oath.SignerIdentity
	now          time.Time
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	repoDir := t.TempDir()
	initGitRepo(t, repoDir)

	g, err := gitplumb.New(repoDir)
	if err != nil {
		t.Fatalf("gitplumb.New: %v", err)
	}
	pe := policy.NewEngine()
	rs := receipt.NewService()
	st, err := review.NewStore(filepath.Join(t.TempDir(), "review.json"))
	if err != nil {
		t.Fatalf("review.NewStore: %v", err)
	}
	res := review.NewResolver(st)
	ev := gate.NewEvaluator(pe, rs, res)

	vPub, vPriv, vLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("gen verifier key: %v", err)
	}
	aPub, aPriv, aLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("gen agent key: %v", err)
	}
	mPub, mPriv, mLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("gen maintainer key: %v", err)
	}

	_, vKeyID, err := receipt.ParseOpenSSHPublicKey(vLine)
	if err != nil {
		t.Fatalf("parse verifier key: %v", err)
	}
	_, aKeyID, err := receipt.ParseOpenSSHPublicKey(aLine)
	if err != nil {
		t.Fatalf("parse agent key: %v", err)
	}
	_, mKeyID, err := receipt.ParseOpenSSHPublicKey(mLine)
	if err != nil {
		t.Fatalf("parse maintainer key: %v", err)
	}

	pol := defaultPolicy(t, pe)

	return &testEnv{
		t:            t,
		repoDir:      repoDir,
		git:          g,
		polEngine:    pe,
		receiptSvc:   rs,
		reviewStore:  st,
		resolver:     res,
		evaluator:    ev,
		pol:          pol,
		verifierPub:  vPub,
		verifierPriv: vPriv,
		verifierLine: vLine,
		verifierID: oath.SignerIdentity{
			Principal: "ci-verifier@oath.dev",
			Role:      "verifier",
			PublicKey: vLine,
			KeyID:     vKeyID,
		},
		agentPub:  aPub,
		agentPriv: aPriv,
		agentLine: aLine,
		agentID: oath.SignerIdentity{
			Principal: "agent@oath.dev",
			Role:      "agent",
			PublicKey: aLine,
			KeyID:     aKeyID,
		},
		maintPub:  mPub,
		maintPriv: mPriv,
		maintLine: mLine,
		maintID: oath.SignerIdentity{
			Principal: "alice@oath.dev",
			Role:      "maintainer",
			PublicKey: mLine,
			KeyID:     mKeyID,
		},
		now: time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC),
	}
}

func defaultTier2Props() oath.IsolationProperties {
	return oath.IsolationProperties{
		EphemeralSandbox:       true,
		ReadOnlyInputs:         true,
		PrivateWritableOutputs: true,
		CleanHomeTmp:           true,
		NetworkDenied:          true,
		ResourceLimitsEnforced: true,
		ExternalSupervisor:     true,
	}
}

func defaultPolicy(t *testing.T, pe *policy.Engine) *oath.Policy {
	t.Helper()
	p := oath.Policy{
		SchemaVersion:        oath.SchemaVersionPolicy,
		ProjectID:            testProjectID,
		TargetRef:            testTargetRef,
		Mode:                 oath.ModeEnforced,
		TrustEpoch:           1,
		Salt:                 testSalt,
		SpecRootPrefixes:     []string{".oath/spec-chain", ".oath/policy.json", ".oath/allowed_signers", ".oath/revocations"},
		EvidencePrefixes:     []string{".oath/evidence", ".oath/receipts", ".oath/audit"},
		DefaultProfile:       testProfile,
		RequiredProfiles:     []string{testProfile},
		RequiredVerifiers:    []string{testVerifier},
		RequiredReviewQuorum: 1,
		RequirePersonalSig:   true,
		MaxInfraRetries:      2,
		GlobalWorkerBudget:   8,
		HardFloors: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
			ReplayRequired:       false,
		},
		DefaultNewCaseFloor: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier2,
			RequireVerifiedTier2: true,
			OracleIndependence:   "protected_blackbox",
			EvidenceKind:         "go_test_json",
			CoverageMode:         "enumerated",
			MinBound:             1,
		},
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal default policy: %v", err)
	}
	parsed, err := pe.ParsePolicy(raw)
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	return parsed
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func computeSpecDigestFromManifest(pe *policy.Engine, pol *oath.Policy, m *oath.SourceManifest) string {
	type specEntry struct {
		pathBase64 string
		gitMode    string
		objectType string
		sha256Hex  string
	}
	var entries []specEntry
	if m != nil {
		for _, ent := range m.Entries {
			rawPath, err := base64.StdEncoding.DecodeString(ent.PathBase64)
			if err != nil {
				continue
			}
			if pe.ClassifyZone(pol, string(rawPath)) == oath.ZoneSpecRoot {
				entries = append(entries, specEntry{
					pathBase64: ent.PathBase64,
					gitMode:    ent.GitMode,
					objectType: ent.ObjectType,
					sha256Hex:  ent.SHA256,
				})
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].pathBase64 < entries[j].pathBase64 })
	h := sha256.New()
	h.Write([]byte("oath.spec-digest/v1\n"))
	for _, ent := range entries {
		fmt.Fprintf(h, "%s\t%s\t%s\t%s\n", ent.pathBase64, ent.gitMode, ent.objectType, ent.sha256Hex)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Oath Test",
		"GIT_AUTHOR_EMAIL=test@oath.dev",
		"GIT_COMMITTER_NAME=Oath Test",
		"GIT_COMMITTER_EMAIL=test@oath.dev",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	runGit(t, dir, "init", "-b", "main")
	runGit(t, dir, "config", "user.name", "Oath Test")
	runGit(t, dir, "config", "user.email", "test@oath.dev")
}

func writeFile(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, content, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func commitFiles(t *testing.T, dir, msg string, files map[string]string) string {
	t.Helper()
	for rel, content := range files {
		writeFile(t, dir, rel, []byte(content))
		runGit(t, dir, "add", "--", rel)
	}
	runGit(t, dir, "commit", "--allow-empty", "-m", msg)
	return runGit(t, dir, "rev-parse", "HEAD")
}

func commitTreeWithParent(t *testing.T, dir, treeOID, parentOID, msg string) string {
	t.Helper()
	args := []string{"commit-tree", treeOID, "-m", msg}
	if parentOID != "" {
		args = []string{"commit-tree", treeOID, "-p", parentOID, "-m", msg}
	}
	return runGit(t, dir, args...)
}

func (e *testEnv) makeManifest(commitOID string) *oath.SourceManifest {
	e.t.Helper()
	m, err := e.git.BuildSourceManifest(context.Background(), commitOID, e.pol.AllowSubmodules, e.pol.AllowLFS)
	if err != nil {
		e.t.Fatalf("BuildSourceManifest(%s): %v", commitOID, err)
	}
	return m
}

func (e *testEnv) makeDiff(baseOID, candOID string) []oath.GitDiffEntry {
	e.t.Helper()
	d, err := e.git.DiffTree(context.Background(), baseOID, candOID)
	if err != nil {
		e.t.Fatalf("DiffTree(%s, %s): %v", baseOID, candOID, err)
	}
	return d
}

func (e *testEnv) defaultInventory(ids ...string) oath.Inventory {
	inv := oath.Inventory{
		SchemaVersion: "oath.inventory/v1",
		Profile:       testProfile,
		Platform:      testPlatform,
	}
	for _, id := range ids {
		inv.Cases = append(inv.Cases, oath.InventoryCase{
			ID:      id,
			Suite:   "example.com/pkg",
			Leaf:    id,
			Purpose: "contract",
			Profile: testProfile,
			Commitment: oath.AssuranceDimensions{
				MinIsolationTier:     oath.Tier2,
				RequireVerifiedTier2: true,
				OracleIndependence:   "protected_blackbox",
				EvidenceKind:         "go_test_json",
				CoverageMode:         "enumerated",
				MinBound:             1,
			},
		})
	}
	return inv
}

func (e *testEnv) passingObs(ids ...string) []oath.ObservedCase {
	out := make([]oath.ObservedCase, 0, len(ids))
	for _, id := range ids {
		out = append(out, oath.ObservedCase{
			ID:            id,
			Package:       "example.com/pkg",
			Test:          id,
			Leaf:          id,
			Purpose:       "contract",
			Status:        oath.CasePass,
			DurationMS:    5,
			TerminalCount: 1,
			Platform:      testPlatform,
			Independent:   true,
			EventID:       "evt-" + sha256Hex([]byte(id))[:12],
		})
	}
	return out
}

func (e *testEnv) makeImplOutcome(runID, candCommit string, manifest *oath.SourceManifest, specDigest string, obs []oath.ObservedCase) *oath.VerifierOutcome {
	tree := ""
	md := ""
	sm := oath.SourceManifest{}
	if manifest != nil {
		tree = manifest.TreeOID
		md = manifest.Digest
		sm = *manifest
	}
	expected := make([]string, 0, len(obs))
	for _, o := range obs {
		expected = append(expected, o.ID)
	}
	return &oath.VerifierOutcome{
		SchemaVersion:            oath.SchemaVersionVerifierOutcome,
		ProjectID:                testProjectID,
		SubjectKind:              oath.SubjectKindImplementation,
		ManifestDigest:           md,
		Purpose:                  "contract",
		Group:                    testGroup,
		ObligationRevision:       "rev-1",
		DependencyManifestDigest: sha256Hex([]byte("deps-v1")),
		PolicyDigest:             e.pol.Digest,
		SpecIdentity:             specDigest,
		TrustEpoch:               e.pol.TrustEpoch,
		Salt:                     e.pol.Salt,
		ObservableInputsDigest:   sha256Hex([]byte(candCommit + "|" + tree + "|" + md + "|" + e.pol.Salt)),
		RunID:                    runID,
		ShardID:                  "shard-0",
		VerifierID:               testVerifier,
		VerifierBinaryDigest:     sha256Hex([]byte("oath-verifier-bin")),
		CheckerID:                "gotest",
		CheckerDigest:            sha256Hex([]byte("gotest-checker")),
		InvocationDigest:         sha256Hex([]byte("go test -json -count=1 ./...")),
		EnvironmentDigest:        sha256Hex([]byte("minimal-env")),
		Platform:                 testPlatform,
		Profile:                  testProfile,
		ActualIsolationTier:      oath.Tier2,
		ActualIsolationProps:     defaultTier2Props(),
		TrustDomain:              "ci-tier2",
		EvidenceKind:             "go_test_json",
		OracleIndependence:       "protected_blackbox",
		IndependentObserver:      true,
		Complete:                 true,
		Bounds:                   1,
		ReplayStatus:             "not_applicable",
		DomainVerdict:            oath.VerdictPass,
		ExecutionError:           oath.NullExecutionError(),
		Implementation: &oath.ImplOutcomePayload{
			ProducingCommit:       candCommit,
			CandidateTree:         tree,
			SourceManifest:        sm,
			TestedObjectDigest:    sha256Hex([]byte(tree)),
			EffectiveConfigDigest: sha256Hex([]byte("cfg")),
			ExpectedScope:         expected,
			ObservedCases:         obs,
		},
	}
}

func (e *testEnv) signStatementDSSE(stmt *oath.InTotoStatement, ns string, signer oath.SignerIdentity, priv ed25519.PrivateKey) *oath.DSSEEnvelope {
	e.t.Helper()
	env, err := receipt.SignStatement(stmt, ns, signer.KeyID, priv)
	if err != nil {
		e.t.Fatalf("SignStatement: %v", err)
	}
	return env
}

func (e *testEnv) makeView(baseCommit, regRev string) oath.AuthoritativeView {
	return oath.AuthoritativeView{
		Mode:                  "git_only",
		BaseCommit:            baseCommit,
		RegressionSetRevision: regRev,
		ViewDigest:            sha256Hex([]byte(baseCommit + "|" + regRev + "|" + e.pol.Digest)),
	}
}

func (e *testEnv) makeApprovedAssignment(key oath.AssignmentKey, scope string, rev oath.Counter, pred *oath.Counter, eventID, parentSpec, newSpec, proof string, ts time.Time) oath.AssignmentRecord {
	return oath.AssignmentRecord{
		Key:                  key,
		Scope:                scope,
		Revision:             rev,
		PredecessorRevision:  pred,
		State:                oath.AssignmentApproved,
		Actor:                e.maintID.Principal,
		ActorRole:            "maintainer",
		EventID:              eventID,
		ParentSpecDigest:     parentSpec,
		ProposalDigest:       sha256Hex([]byte("proposal:" + newSpec)),
		CanonicalDeltaDigest: sha256Hex([]byte("delta:" + parentSpec + "->" + newSpec)),
		EffectiveSpecDigest:  newSpec,
		RenderedRevisionHash: sha256Hex([]byte("rendered:" + eventID)),
		AuthorizationProof:   proof,
		RecordedAt:           ts,
	}
}

func (e *testEnv) makeCompleteAdmissionReceipt(baseCommit, candCommit string, view oath.AuthoritativeView, specDigest string) (*oath.AdmissionReceipt, string) {
	e.t.Helper()
	treeOID := runGit(e.t, e.repoDir, "rev-parse", candCommit+"^{tree}")
	m := e.makeManifest(candCommit)
	inv := e.defaultInventory("pkg/TestPublished")
	obs := e.passingObs("pkg/TestPublished")
	rec := &oath.AdmissionReceipt{
		SchemaVersion:        oath.SchemaVersionAdmission,
		ProjectID:            testProjectID,
		TargetRef:            testTargetRef,
		BaseCommit:           baseCommit,
		CandidateCommit:      candCommit,
		CandidateTree:        treeOID,
		SourceManifestDigest: m.Digest,
		View:                 view,
		ActivePolicyDigest:   e.pol.Digest,
		ProposedPolicyDigest: e.pol.Digest,
		ExpectedSpecDigest:   specDigest,
		ActualSpecDigest:     specDigest,
		TrustEpoch:           e.pol.TrustEpoch,
		RequiredSigners:      []string{e.verifierID.Principal},
		AssignmentSnapshot: oath.AssignmentSnapshot{
			SnapshotID:          "snap-pub",
			AuthoritativeLookup: true,
			AuthoritativeAbsent: true,
		},
		RequiredProfiles:    []string{testProfile},
		RequiredVerifiers:   []string{testVerifier},
		ExpectedInventory:   inv,
		ObservedCases:       obs,
		NextInventory:       inv,
		SealedGroupIDs:      []string{testGroup},
		SealedRunIDs:        []string{"run-pub-1"},
		ImplEvidenceDigests: []string{sha256Hex([]byte("impl-ev-" + candCommit))},
		Status:              oath.StatusEligible,
		IssuedAt:            e.now,
	}
	digest, err := receipt.SHA256Canonical(rec)
	if err != nil {
		e.t.Fatalf("SHA256Canonical receipt: %v", err)
	}
	return rec, digest
}

func (e *testEnv) baseGateInput(baseCommit, candCommit, specDigest string, manifest *oath.SourceManifest, diff []oath.GitDiffEntry, inv oath.Inventory, out *oath.VerifierOutcome) oath.GateInput {
	expObs := ""
	if out != nil {
		expObs = out.ObservableInputsDigest
	}
	return oath.GateInput{
		Mode:                      oath.ModeEnforced,
		Scope:                     "gate",
		ProjectID:                 testProjectID,
		TargetRef:                 testTargetRef,
		BaseCommit:                baseCommit,
		CandidateCommit:           candCommit,
		View:                      e.makeView(baseCommit, ""),
		Policy:                    e.pol,
		ProposedPolicyDigest:      e.pol.Digest,
		ExpectedObservableDigest:  expObs,
		ConfiguredRequiredSigners: []string{e.verifierID.Principal, e.maintID.Principal},
		ParentSpecDigest:          specDigest,
		CandidateSpecDigest:       specDigest,
		Diff:                      diff,
		SourceManifest:            manifest,
		AcceptedInventory:         inv,
		AssignmentSnapshot: oath.AssignmentSnapshot{
			SnapshotID:          "snap-1",
			AuthoritativeLookup: true,
			AuthoritativeAbsent: true,
		},
		VerifierOutcomes: []*oath.VerifierOutcome{out},
		VerifiedSigners:  map[string]oath.SignerIdentity{out.RunID: e.verifierID},
		OracleControls: []oath.OracleControl{
			{
				OracleID:             "oracle-core",
				GoodWitnessPassed:    true,
				BadVariantPassed:     false,
				BadVariantFailReason: "wrong_output",
				ExpectedFailReason:   "wrong_output",
				PremisesSatisfiable:  true,
			},
		},
		Platform: testPlatform,
		Now:      e.now,
	}
}

func (e *testEnv) makeValidWaiver(baseCommit, candCommit, treeOID, diffDigest, oldSpec, newSpec string, controls []string) *oath.Waiver {
	exp := e.now.Add(1 * time.Hour)
	return &oath.Waiver{
		SchemaVersion:       oath.SchemaVersionWaiver,
		WaiverID:            fmt.Sprintf("waiver-%s", candCommit[:8]),
		ProjectID:           testProjectID,
		TargetRef:           testTargetRef,
		BaseCommit:          baseCommit,
		CandidateCommit:     candCommit,
		TreeDigest:          treeOID,
		DiffDigest:          diffDigest,
		OldPolicyDigest:     e.pol.Digest,
		NewPolicyDigest:     e.pol.Digest,
		OldSpecDigest:       oldSpec,
		NewSpecDigest:       newSpec,
		AffectedControls:    controls,
		PermittedChange:     "scoped_control_update",
		Reason:              "approved test control update",
		SignerID:            e.maintID.Principal,
		SignerRole:          "maintainer",
		PersonalProofRef:    "sshsig:alice-personal-001",
		QuorumSigners:       []string{e.maintID.Principal},
		ExpiresAt:           &exp,
		OneUse:              true,
		DistinctFromMeaning: true,
	}
}

func assertGateStatus(t *testing.T, out *oath.GateOutput, wantStatus oath.GateStatus, wantReason string) {
	t.Helper()
	if out.Status != wantStatus {
		t.Fatalf("gate status=%q reason=%q, want status=%q reason=%q (findings=%+v)", out.Status, out.ReasonCode, wantStatus, wantReason, out.Findings)
	}
	if wantReason != "" && out.ReasonCode != wantReason {
		t.Fatalf("gate reason=%q, want %q (status=%q findings=%+v)", out.ReasonCode, wantReason, out.Status, out.Findings)
	}
	if out.Status == oath.StatusEligible {
		if out.Receipt == nil || out.Evaluation != nil {
			t.Fatalf("eligible output must have Receipt!=nil and Evaluation==nil")
		}
	} else {
		if out.Receipt != nil || out.Evaluation == nil {
			t.Fatalf("non-eligible output (%s) must have Receipt==nil and Evaluation!=nil", out.Status)
		}
	}
}
