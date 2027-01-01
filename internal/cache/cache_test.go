package cache

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func testManifestDigest(tag string) string {
	return ComputeSHA256Hex([]byte(tag))
}

func makeTestKeyAndOutcome(salt, trustDomain string, tier oath.IsolationTier) (ResultCacheKey, *oath.VerifierOutcome) {
	md := testManifestDigest("manifest-" + trustDomain)
	obsDigest := ComputeSHA256Hex([]byte("obs-" + salt + "-" + trustDomain))
	polDigest := ComputeSHA256Hex([]byte("policy"))
	specID := "spec-v1"
	key := ResultCacheKey{
		Schema:                       ResultCacheKeySchema,
		Salt:                         salt,
		ProjectID:                    "proj-oath",
		TrustDomain:                  trustDomain,
		ActualTier:                   tier,
		SubjectKind:                  oath.SubjectKindImplementation,
		ManifestDigest:               md,
		ObservableInputsDigest:       obsDigest,
		CheckedSubjectDigest:         ComputeSHA256Hex([]byte("checked-subj")),
		ObligationRevision:           "rev-1",
		Purpose:                      "ci-gate",
		GroupScopeDigest:             ComputeSHA256Hex([]byte("group-scope")),
		DependencyManifestDigest:     ComputeSHA256Hex([]byte("deps")),
		ApplicablePolicyDigest:       polDigest,
		ApplicableSpecIdentity:       specID,
		RequiredInventoryScopeDigest: ComputeSHA256Hex([]byte("inv-scope")),
		DiscoveryRuleDigest:          ComputeSHA256Hex([]byte("disc-rule")),
		VerifierID:                   "verifier-go",
		VerifierBinaryDigest:         ComputeSHA256Hex([]byte("vbin")),
		CheckerDigest:                ComputeSHA256Hex([]byte("checker")),
		InvocationDigest:             ComputeSHA256Hex([]byte("invoc")),
		EnvironmentDigest:            ComputeSHA256Hex([]byte("env")),
		Platform:                     "linux/amd64",
		Profile:                      "go-default",
		IsolationRequirements:        "tier2-verified",
		ReplayRequirements:           "none",
		AllowedAssumptions:           []string{"linux-kernel"},
		Bounds:                       100,
		Seed:                         "seed-42",
		ExtraInputs:                  map[string]string{"mode": "strict"},
	}
	out := &oath.VerifierOutcome{
		SchemaVersion:            oath.SchemaVersionVerifierOutcome,
		ProjectID:                key.ProjectID,
		SubjectKind:              key.SubjectKind,
		ManifestDigest:           key.ManifestDigest,
		Purpose:                  key.Purpose,
		Group:                    "group-a",
		ObligationRevision:       key.ObligationRevision,
		DependencyManifestDigest: key.DependencyManifestDigest,
		PolicyDigest:             key.ApplicablePolicyDigest,
		SpecIdentity:             key.ApplicableSpecIdentity,
		TrustEpoch:               1,
		Salt:                     key.Salt,
		ObservableInputsDigest:   key.ObservableInputsDigest,
		RunID:                    "run-1",
		ShardID:                  "shard-0",
		VerifierID:               key.VerifierID,
		VerifierBinaryDigest:     key.VerifierBinaryDigest,
		CheckerID:                "gotest",
		CheckerDigest:            key.CheckerDigest,
		InvocationDigest:         key.InvocationDigest,
		EnvironmentDigest:        key.EnvironmentDigest,
		Platform:                 key.Platform,
		Profile:                  key.Profile,
		ActualIsolationTier:      tier,
		ActualIsolationProps: oath.IsolationProperties{
			EphemeralSandbox:       true,
			ReadOnlyInputs:         true,
			PrivateWritableOutputs: true,
			CleanHomeTmp:           true,
			NetworkDenied:          true,
			ResourceLimitsEnforced: true,
			ExternalSupervisor:     true,
			HeldOutController:      tier == oath.Tier3,
		},
		TrustDomain:         key.TrustDomain,
		EvidenceKind:        "go_test_json",
		OracleIndependence:  "protected_blackbox",
		IndependentObserver: true,
		Complete:            true,
		Bounds:              key.Bounds,
		Seed:                key.Seed,
		ReplayStatus:        "not_applicable",
		ObservedAssumptions: []string{"linux-kernel"},
		DomainVerdict:       oath.VerdictPass,
		ExecutionError:      oath.NullExecutionError(),
		Implementation: &oath.ImplOutcomePayload{
			ProducingCommit:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			CandidateTree:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			SourceManifest:        oath.SourceManifest{SchemaVersion: oath.SchemaVersionSourceManifest, TreeOID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Digest: key.ManifestDigest},
			TestedObjectDigest:    ComputeSHA256Hex([]byte("tested-obj")),
			EffectiveConfigDigest: ComputeSHA256Hex([]byte("eff-cfg")),
			ExpectedScope:         []string{"pkg/a"},
			ObservedCases: []oath.ObservedCase{
				{ID: "TestA", Package: "pkg/a", Test: "TestA", Leaf: "TestA", Purpose: "ci-gate", Status: oath.CasePass, TerminalCount: 1, Platform: "linux/amd64", Independent: true},
			},
		},
	}
	return key, out
}

func newTestSigner(t *testing.T, principal, role string, revoked bool, validAfter, validBefore *time.Time) (ed25519.PrivateKey, oath.SignerIdentity) {
	t.Helper()
	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	_, keyID, err := receipt.ParseOpenSSHPublicKey(pubLine)
	if err != nil {
		t.Fatalf("ParseOpenSSHPublicKey: %v", err)
	}
	return priv, oath.SignerIdentity{
		Principal:   principal,
		Role:        role,
		PublicKey:   pubLine,
		KeyID:       keyID,
		Revoked:     revoked,
		Namespaces:  []string{oath.SSHSIGNamespaceVerifier},
		ValidAfter:  validAfter,
		ValidBefore: validBefore,
	}
}

func signOutcome(t *testing.T, out *oath.VerifierOutcome, priv ed25519.PrivateKey, keyID string) *oath.DSSEEnvelope {
	t.Helper()
	pred, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal outcome: %v", err)
	}
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{Name: out.ProjectID, Digest: map[string]string{"sha256": out.ManifestDigest}},
		},
		PredicateType: oath.PredicateTypeVerifierOutcome,
		Predicate:     pred,
	}
	env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, keyID, priv)
	if err != nil {
		t.Fatalf("SignStatement: %v", err)
	}
	return env
}

func TestResultCacheHitMissAndKillSwitch(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "oath-cache")
	c, err := NewResultCache(baseDir, true, true)
	if err != nil {
		t.Fatalf("NewResultCache: %v", err)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	priv, signer := newTestSigner(t, "ci-verifier", "verifier", false, nil, nil)
	key, out := makeTestKeyAndOutcome("salt-1", "protected-ci", oath.Tier2)
	env := signOutcome(t, out, priv, signer.KeyID)

	opts := LookupOptions{
		AllowedSigners:           []oath.SignerIdentity{signer},
		ExpectedSalt:             key.Salt,
		ExpectedObservableDigest: key.ObservableInputsDigest,
		RequiredTier:             oath.Tier2,
		Now:                      now,
	}

	// Cold miss before store.
	res, err := c.Lookup(key, opts)
	if err != nil || res.Hit {
		t.Fatalf("expected cold miss, got res=%+v err=%v", res, err)
	}

	if err := c.Store(key, env, opts); err != nil {
		t.Fatalf("Store: %v", err)
	}

	// Verified cache hit.
	res, err = c.Lookup(key, opts)
	if err != nil || !res.Hit || res.Outcome == nil || res.Signer.Principal != "ci-verifier" {
		t.Fatalf("expected verified hit, got res=%+v err=%v", res, err)
	}

	// Bypass flags always return miss with ColdBuild where applicable.
	for _, tc := range []struct {
		name string
		mod  func(*LookupOptions)
	}{
		{"NoCache", func(o *LookupOptions) { o.NoCache = true }},
		{"FreshRequired", func(o *LookupOptions) { o.FreshRequired = true }},
		{"UnboundedInputs", func(o *LookupOptions) { o.UnboundedInputs = true }},
	} {
		o := opts
		tc.mod(&o)
		got, err := c.Lookup(key, o)
		if err != nil || got.Hit || !got.ColdBuild {
			t.Fatalf("%s expected cold miss, got %+v err=%v", tc.name, got, err)
		}
	}

	// Kill-switch turns every lookup into a miss immediately without breaking execution.
	c.Disable()
	if c.Enabled() {
		t.Fatal("expected cache disabled after Disable()")
	}
	res, err = c.Lookup(key, opts)
	if err != nil || res.Hit || !res.ColdBuild || res.MissReason != "cache_disabled" {
		t.Fatalf("expected kill-switch miss, got %+v err=%v", res, err)
	}
	c.Enable()
	res, err = c.Lookup(key, opts)
	if err != nil || !res.Hit {
		t.Fatalf("expected hit after Enable(), got %+v err=%v", res, err)
	}
}

func TestResultCacheAllKeyFieldsContributeToDigest(t *testing.T) {
	base, _ := makeTestKeyAndOutcome("salt-1", "domain-a", oath.Tier2)
	baseDigest, err := base.Digest()
	if err != nil {
		t.Fatalf("base Digest: %v", err)
	}

	// Verify key mutations across observable inputs change the canonical digest.
	mutations := []struct {
		name string
		mod  func(*ResultCacheKey)
	}{
		{"salt", func(k *ResultCacheKey) { k.Salt = "salt-2" }},
		{"project_id", func(k *ResultCacheKey) { k.ProjectID = "proj-2" }},
		{"trust_domain", func(k *ResultCacheKey) { k.TrustDomain = "domain-b" }},
		{"actual_tier", func(k *ResultCacheKey) { k.ActualTier = oath.Tier1 }},
		{"subject_kind", func(k *ResultCacheKey) { k.SubjectKind = oath.SubjectKindDesign }},
		{"manifest_digest", func(k *ResultCacheKey) { k.ManifestDigest = testManifestDigest("other") }},
		{"observable_inputs_digest", func(k *ResultCacheKey) { k.ObservableInputsDigest = "other-obs" }},
		{"checked_subject_digest", func(k *ResultCacheKey) { k.CheckedSubjectDigest = "other-cs" }},
		{"obligation_revision", func(k *ResultCacheKey) { k.ObligationRevision = "rev-2" }},
		{"purpose", func(k *ResultCacheKey) { k.Purpose = "other-purpose" }},
		{"group_scope_digest", func(k *ResultCacheKey) { k.GroupScopeDigest = "other-gs" }},
		{"dependency_manifest_digest", func(k *ResultCacheKey) { k.DependencyManifestDigest = "other-dm" }},
		{"applicable_policy_digest", func(k *ResultCacheKey) { k.ApplicablePolicyDigest = "other-pol" }},
		{"applicable_spec_identity", func(k *ResultCacheKey) { k.ApplicableSpecIdentity = "spec-v2" }},
		{"required_inventory_scope_digest", func(k *ResultCacheKey) { k.RequiredInventoryScopeDigest = "other-inv" }},
		{"discovery_rule_digest", func(k *ResultCacheKey) { k.DiscoveryRuleDigest = "other-disc" }},
		{"verifier_id", func(k *ResultCacheKey) { k.VerifierID = "verifier-2" }},
		{"verifier_binary_digest", func(k *ResultCacheKey) { k.VerifierBinaryDigest = "other-vbin" }},
		{"checker_digest", func(k *ResultCacheKey) { k.CheckerDigest = "other-chk" }},
		{"invocation_digest", func(k *ResultCacheKey) { k.InvocationDigest = "other-invoc" }},
		{"environment_digest", func(k *ResultCacheKey) { k.EnvironmentDigest = "other-env" }},
		{"platform", func(k *ResultCacheKey) { k.Platform = "darwin/arm64" }},
		{"profile", func(k *ResultCacheKey) { k.Profile = "strict" }},
		{"isolation_requirements", func(k *ResultCacheKey) { k.IsolationRequirements = "tier3" }},
		{"replay_requirements", func(k *ResultCacheKey) { k.ReplayRequirements = "required" }},
		{"allowed_assumptions", func(k *ResultCacheKey) { k.AllowedAssumptions = []string{"a", "b"} }},
		{"bounds", func(k *ResultCacheKey) { k.Bounds = 200 }},
		{"seed", func(k *ResultCacheKey) { k.Seed = "seed-99" }},
		{"extra_inputs", func(k *ResultCacheKey) { k.ExtraInputs = map[string]string{"mode": "loose"} }},
	}

	for _, tc := range mutations {
		k := base
		k.ExtraInputs = map[string]string{"mode": "strict"}
		k.AllowedAssumptions = []string{"linux-kernel"}
		tc.mod(&k)
		got, err := k.Digest()
		if err != nil {
			t.Fatalf("%s Digest error: %v", tc.name, err)
		}
		if got == baseDigest {
			t.Fatalf("mutation of %s failed to change ResultCacheKey digest", tc.name)
		}
	}
}

func TestResultCacheRejectsAdmissionReceiptAndRevokedExpiredAndSaltLeak(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "oath-cache")
	c, err := NewResultCache(baseDir, true, true)
	if err != nil {
		t.Fatalf("NewResultCache: %v", err)
	}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	priv, signer := newTestSigner(t, "ci-verifier", "verifier", false, nil, nil)
	key, out := makeTestKeyAndOutcome("salt-A", "domain-a", oath.Tier2)
	env := signOutcome(t, out, priv, signer.KeyID)
	opts := LookupOptions{
		AllowedSigners:           []oath.SignerIdentity{signer},
		ExpectedSalt:             "salt-A",
		ExpectedObservableDigest: key.ObservableInputsDigest,
		RequiredTier:             oath.Tier2,
		Now:                      now,
	}

	// Never cache AdmissionReceipt!
	_, admPriv, admPub, _ := receipt.GenerateEd25519Keypair()
	_, admKeyID, _ := receipt.ParseOpenSSHPublicKey(admPub)
	admStmt := &oath.InTotoStatement{
		Type:          oath.InTotoStatementTypeV1,
		Subject:       []oath.InTotoSubject{{Name: "proj-oath", Digest: map[string]string{"sha256": key.ManifestDigest}}},
		PredicateType: oath.PredicateTypeAdmission,
		Predicate:     json.RawMessage(`{"status":"eligible"}`),
	}
	admEnv, err := receipt.SignStatement(admStmt, oath.SSHSIGNamespaceAdmission, admKeyID, admPriv)
	if err != nil {
		t.Fatalf("SignStatement admission: %v", err)
	}
	if err := c.Store(key, admEnv, opts); err == nil {
		t.Fatal("expected Store to reject AdmissionReceipt envelope")
	}

	// Valid store.
	if err := c.Store(key, env, opts); err != nil {
		t.Fatalf("Store: %v", err)
	}

	// Salt change MUST NOT hit cached entry.
	saltOpts := opts
	saltOpts.ExpectedSalt = "salt-B"
	res, err := c.Lookup(key, saltOpts)
	if err != nil || res.Hit || res.MissReason != oath.ReasonSaltMismatch {
		t.Fatalf("expected salt_mismatch miss, got %+v err=%v", res, err)
	}

	// Revoked signer MUST invalidate cached entry on lookup!
	revokedSigner := signer
	revokedSigner.Revoked = true
	revOpts := opts
	revOpts.AllowedSigners = []oath.SignerIdentity{revokedSigner}
	res, err = c.Lookup(key, revOpts)
	if err != nil || res.Hit {
		t.Fatalf("expected miss when signer revoked, got %+v err=%v", res, err)
	}

	// Expired signer window MUST invalidate cached entry on lookup!
	past := now.Add(-time.Minute)
	expSigner := signer
	expSigner.ValidBefore = &past
	expOpts := opts
	expOpts.AllowedSigners = []oath.SignerIdentity{expSigner}
	res, err = c.Lookup(key, expOpts)
	if err != nil || res.Hit {
		t.Fatalf("expected miss when signer expired, got %+v err=%v", res, err)
	}

	// Tier downgrade MUST invalidate cached entry (required Tier 2 vs cached Tier 1).
	t1Key, t1Out := makeTestKeyAndOutcome("salt-t1", "domain-t1", oath.Tier1)
	t1Env := signOutcome(t, t1Out, priv, signer.KeyID)
	t1Opts := opts
	t1Opts.ExpectedSalt = t1Key.Salt
	t1Opts.ExpectedObservableDigest = t1Key.ObservableInputsDigest
	t1Opts.RequiredTier = oath.Tier1
	if err := c.Store(t1Key, t1Env, t1Opts); err != nil {
		t.Fatalf("Store tier1: %v", err)
	}
	t1Opts.RequiredTier = oath.Tier2
	res, err = c.Lookup(t1Key, t1Opts)
	if err != nil || res.Hit || res.MissReason != oath.ReasonUnverifiedIsolation {
		t.Fatalf("expected tier downgrade miss, got %+v err=%v", res, err)
	}

	// Signed failing outcome injected directly on disk MUST be rejected on Lookup!
	failKey, failOut := makeTestKeyAndOutcome("salt-fail", "domain-fail", oath.Tier2)
	failOut.DomainVerdict = oath.VerdictFail
	failEnv := signOutcome(t, failOut, priv, signer.KeyID)
	failDigest, _ := failKey.Digest()
	partDir := c.PartitionDir(failKey.ActualTier, failKey.TrustDomain)
	if err := os.MkdirAll(partDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	rawFail, _ := json.Marshal(CacheEntry{
		SchemaVersion: ResultCacheEntrySchema,
		KeyDigest:     failDigest,
		Key:           failKey.normalizedCopy(),
		Envelope:      *failEnv,
		StoredAt:      now,
	})
	if err := os.WriteFile(filepath.Join(partDir, failDigest+".json"), rawFail, 0o600); err != nil {
		t.Fatalf("write fail entry: %v", err)
	}
	failOpts := opts
	failOpts.ExpectedSalt = failKey.Salt
	failOpts.ExpectedObservableDigest = failKey.ObservableInputsDigest
	res, err = c.Lookup(failKey, failOpts)
	if err != nil || res.Hit || res.MissReason != oath.ReasonRequiredCaseFailed {
		t.Fatalf("expected signed failing outcome rejected, got %+v err=%v", res, err)
	}
}

func TestResultCachePhysicalIsolationTier3SymlinksAndCIPaths(t *testing.T) {
	// 1. Local user cache path rejected in CI mode.
	if _, err := NewResultCache("/home/alice/.cache/oath", true, true); err == nil {
		t.Fatal("expected local user cache path to be rejected in CI mode")
	}

	// 2. Group/world-writable base dir rejected.
	writableBase := filepath.Join(t.TempDir(), "writable")
	if err := os.MkdirAll(writableBase, 0o777); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(writableBase, 0o777); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := NewResultCache(writableBase, true, true); err == nil {
		t.Fatal("expected world-writable baseDir to be rejected")
	}

	// 3. Tier 3 preserves cold starts (Store rejected, Lookup returns cold miss).
	baseDir := filepath.Join(t.TempDir(), "clean-cache")
	c, err := NewResultCache(baseDir, true, true)
	if err != nil {
		t.Fatalf("NewResultCache: %v", err)
	}
	priv, signer := newTestSigner(t, "ci-verifier", "verifier", false, nil, nil)
	t3Key, t3Out := makeTestKeyAndOutcome("salt-t3", "held-out", oath.Tier3)
	t3Env := signOutcome(t, t3Out, priv, signer.KeyID)
	t3Opts := LookupOptions{
		AllowedSigners:           []oath.SignerIdentity{signer},
		ExpectedSalt:             t3Key.Salt,
		ExpectedObservableDigest: t3Key.ObservableInputsDigest,
		RequiredTier:             oath.Tier3,
		Now:                      time.Now().UTC(),
	}
	if err := c.Store(t3Key, t3Env, t3Opts); err == nil {
		t.Fatal("expected Store to reject Tier 3 mutable cache write")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonCacheIsolationViolation {
			t.Fatalf("unexpected Tier 3 error: %v", err)
		}
	}
	res, err := c.Lookup(t3Key, t3Opts)
	if err != nil || res.Hit || !res.ColdBuild || res.MissReason != "tier3_cold_start" {
		t.Fatalf("expected Tier 3 cold start miss, got %+v err=%v", res, err)
	}

	// 4. Symlink escaping partition directory MUST be rejected.
	t2Key, t2Out := makeTestKeyAndOutcome("salt-sym", "domain-sym", oath.Tier2)
	t2Env := signOutcome(t, t2Out, priv, signer.KeyID)
	t2Opts := LookupOptions{
		AllowedSigners:           []oath.SignerIdentity{signer},
		ExpectedSalt:             t2Key.Salt,
		ExpectedObservableDigest: t2Key.ObservableInputsDigest,
		RequiredTier:             oath.Tier2,
		Now:                      time.Now().UTC(),
	}
	if err := c.Store(t2Key, t2Env, t2Opts); err != nil {
		t.Fatalf("Store tier2: %v", err)
	}
	outsideFile := filepath.Join(t.TempDir(), "escape.json")
	_ = os.WriteFile(outsideFile, []byte("{}"), 0o600)
	partDir := c.PartitionDir(t2Key.ActualTier, t2Key.TrustDomain)
	digest, _ := t2Key.Digest()
	entryPath := filepath.Join(partDir, digest+".json")
	_ = os.Remove(entryPath)
	if err := os.Symlink(outsideFile, entryPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := c.Lookup(t2Key, t2Opts); err == nil {
		t.Fatal("expected symlinked cache entry to be rejected")
	} else if !strings.Contains(err.Error(), oath.ReasonCacheIsolationViolation) {
		t.Fatalf("expected cache isolation violation, got %v", err)
	}
}

func TestResultCacheConcurrentAccess(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "race-cache")
	c, err := NewResultCache(baseDir, true, true)
	if err != nil {
		t.Fatalf("NewResultCache: %v", err)
	}
	priv, signer := newTestSigner(t, "ci-verifier", "verifier", false, nil, nil)
	key, out := makeTestKeyAndOutcome("salt-race", "domain-race", oath.Tier2)
	env := signOutcome(t, out, priv, signer.KeyID)
	opts := LookupOptions{
		AllowedSigners:           []oath.SignerIdentity{signer},
		ExpectedSalt:             key.Salt,
		ExpectedObservableDigest: key.ObservableInputsDigest,
		RequiredTier:             oath.Tier2,
		Now:                      time.Now().UTC(),
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = c.Store(key, env, opts)
		}()
		go func() {
			defer wg.Done()
			_, _ = c.Lookup(key, opts)
		}()
	}
	wg.Wait()
}
