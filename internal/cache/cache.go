// Package cache implements the optional Phase 4 general signed verifier result
// cache with physical (tier, trust_domain) isolation, strict key canonicalization,
// DSSE signature re-verification on every lookup, and an immediate kill-switch (R62).
package cache

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// ResultCacheKeySchema identifies the canonical result cache key format (§7).
	ResultCacheKeySchema = "oath.result-cache-key/v1"
	// ResultCacheEntrySchema identifies the persisted signed cache entry envelope.
	ResultCacheEntrySchema = "oath.result-cache-entry/v1"
)

// AllowedVerifierRoles defines the strict allowlist of roles permitted to sign
// cacheable VerifierOutcome envelopes.
var AllowedVerifierRoles = map[string]bool{
	"verifier": true,
}

// ResultCacheKey captures every canonical observable input field required by
// docs/SPEC.md §7 for general verifier result caching.
type ResultCacheKey struct {
	Schema                       string            `json:"schema"`
	Salt                         string            `json:"salt"`
	ProjectID                    string            `json:"project_id"`
	TrustDomain                  string            `json:"trust_domain"`
	ActualTier                   oath.IsolationTier `json:"actual_tier"`
	SubjectKind                  oath.SubjectKind  `json:"subject_kind"`
	ManifestDigest               string            `json:"manifest_digest"`
	ObservableInputsDigest       string            `json:"observable_inputs_digest"`
	CheckedSubjectDigest         string            `json:"checked_subject_digest"`
	ObligationRevision           string            `json:"obligation_revision"`
	Purpose                      string            `json:"purpose"`
	GroupScopeDigest             string            `json:"group_scope_digest"`
	DependencyManifestDigest     string            `json:"dependency_manifest_digest"`
	ApplicablePolicyDigest       string            `json:"applicable_policy_digest"`
	ApplicableSpecIdentity       string            `json:"applicable_spec_identity"`
	RequiredInventoryScopeDigest string            `json:"required_inventory_scope_digest"`
	DiscoveryRuleDigest          string            `json:"discovery_rule_digest"`
	VerifierID                   string            `json:"verifier_id"`
	VerifierBinaryDigest         string            `json:"verifier_binary_digest"`
	CheckerDigest                string            `json:"checker_digest"`
	InvocationDigest             string            `json:"invocation_digest"`
	EnvironmentDigest            string            `json:"environment_digest"`
	Platform                     string            `json:"platform"`
	Profile                      string            `json:"profile"`
	IsolationRequirements        string            `json:"isolation_requirements"`
	ReplayRequirements           string            `json:"replay_requirements"`
	AllowedAssumptions           []string          `json:"allowed_assumptions"`
	Bounds                       oath.Counter      `json:"bounds"`
	Seed                         string            `json:"seed"`
	ExtraInputs                  map[string]string `json:"extra_inputs"`
}

// Validate checks that all mandatory observable key fields are populated and safe.
func (k ResultCacheKey) Validate() error {
	if k.Schema != ResultCacheKeySchema {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("cache key schema must be %q, got %q", ResultCacheKeySchema, k.Schema), false, nil)
	}
	if strings.ContainsAny(k.TrustDomain, `/\`) || strings.Contains(k.TrustDomain, "..") || strings.TrimSpace(k.TrustDomain) == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("invalid cache key trust_domain %q", k.TrustDomain), false, nil)
	}
	if k.ActualTier < oath.Tier0 || k.ActualTier > oath.Tier3 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("invalid cache key actual_tier %d", k.ActualTier), false, nil)
	}
	switch k.SubjectKind {
	case oath.SubjectKindDesign, oath.SubjectKindImplementation:
	default:
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch,
			fmt.Sprintf("invalid cache key subject_kind %q", k.SubjectKind), false, nil)
	}

	required := []struct {
		name string
		val  string
	}{
		{"salt", k.Salt},
		{"project_id", k.ProjectID},
		{"manifest_digest", k.ManifestDigest},
		{"observable_inputs_digest", k.ObservableInputsDigest},
		{"checked_subject_digest", k.CheckedSubjectDigest},
		{"obligation_revision", k.ObligationRevision},
		{"purpose", k.Purpose},
		{"group_scope_digest", k.GroupScopeDigest},
		{"dependency_manifest_digest", k.DependencyManifestDigest},
		{"applicable_policy_digest", k.ApplicablePolicyDigest},
		{"applicable_spec_identity", k.ApplicableSpecIdentity},
		{"required_inventory_scope_digest", k.RequiredInventoryScopeDigest},
		{"discovery_rule_digest", k.DiscoveryRuleDigest},
		{"verifier_id", k.VerifierID},
		{"verifier_binary_digest", k.VerifierBinaryDigest},
		{"checker_digest", k.CheckerDigest},
		{"invocation_digest", k.InvocationDigest},
		{"environment_digest", k.EnvironmentDigest},
		{"platform", k.Platform},
		{"profile", k.Profile},
		{"isolation_requirements", k.IsolationRequirements},
		{"replay_requirements", k.ReplayRequirements},
	}
	for _, f := range required {
		if strings.TrimSpace(f.val) == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("cache key missing mandatory field %q", f.name), false, nil)
		}
	}
	if !isLowerHex64(k.ManifestDigest) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"cache key manifest_digest must be a 64-hex sha256 digest", false, nil)
	}
	return nil
}

// normalizedCopy returns a deterministic copy of k suitable for RFC 8785 hashing.
func (k ResultCacheKey) normalizedCopy() ResultCacheKey {
	cp := k
	if k.AllowedAssumptions != nil {
		assumptions := make([]string, 0, len(k.AllowedAssumptions))
		seen := make(map[string]struct{}, len(k.AllowedAssumptions))
		for _, a := range k.AllowedAssumptions {
			if _, ok := seen[a]; ok {
				continue
			}
			seen[a] = struct{}{}
			assumptions = append(assumptions, a)
		}
		sort.Strings(assumptions)
		cp.AllowedAssumptions = assumptions
	} else {
		cp.AllowedAssumptions = []string{}
	}
	if k.ExtraInputs != nil {
		extra := make(map[string]string, len(k.ExtraInputs))
		for ek, ev := range k.ExtraInputs {
			extra[ek] = ev
		}
		cp.ExtraInputs = extra
	} else {
		cp.ExtraInputs = map[string]string{}
	}
	return cp
}

// Digest validates k and returns its RFC 8785 canonical SHA-256 hex digest.
func (k ResultCacheKey) Digest() (string, error) {
	if err := k.Validate(); err != nil {
		return "", err
	}
	return receipt.SHA256Canonical(k.normalizedCopy())
}

// CacheEntry is the persisted wrapper stored per key inside a physical
// (actual_tier, trust_domain) partition directory.
type CacheEntry struct {
	SchemaVersion string            `json:"schema_version"`
	KeyDigest     string            `json:"key_digest"`
	Key           ResultCacheKey    `json:"key"`
	Envelope      oath.DSSEEnvelope `json:"envelope"`
	StoredAt      time.Time         `json:"stored_at"`
}

// LookupOptions supplies live verification rules checked on every Lookup and Store.
type LookupOptions struct {
	NoCache                  bool
	FreshRequired            bool
	UnboundedInputs          bool
	CIMode                   bool
	AllowedSigners           []oath.SignerIdentity
	RequiredRoles            []string
	ExpectedSalt             string
	ExpectedObservableDigest string
	ExpectedPolicyDigest     string
	ExpectedSpecIdentity     string
	ExpectedManifestDigest   string
	RequiredTier             oath.IsolationTier
	Now                      time.Time
}

// LookupResult summarizes the outcome of a cache lookup.
type LookupResult struct {
	Hit        bool
	ColdBuild  bool
	Outcome    *oath.VerifierOutcome
	Signer     *oath.SignerIdentity
	KeyDigest  string
	MissReason string
}

// ResultCache stores and re-verifies DSSE-signed VerifierOutcome envelopes in
// physically partitioned directories with an atomic kill-switch.
type ResultCache struct {
	baseDir  string
	ciMode   bool
	enabled  atomic.Bool
	mu       sync.Mutex
	registry *runner.CachePartitionRegistry
}

// NewResultCache constructs a ResultCache rooted at baseDir.
// baseDir must be absolute, must not contain escaping symlinks, must not be
// group/world-writable if it already exists, and in CI mode must not point to
// a local user cache path.
func NewResultCache(baseDir string, ciMode bool, enabled bool) (*ResultCache, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			"result cache baseDir must not be empty", false, nil)
	}
	if !filepath.IsAbs(baseDir) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("result cache baseDir %q must be absolute", baseDir), false, nil)
	}
	cleanBase := filepath.Clean(baseDir)
	resolvedBase, err := resolveBaseDir(cleanBase)
	if err != nil {
		return nil, err
	}
	if ciMode {
		if isLocalCacheDir(cleanBase) || isLocalCacheDir(resolvedBase) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("result cache baseDir %q resolves to forbidden local user cache in CI mode", baseDir), false, nil)
		}
	}
	if info, err := os.Stat(cleanBase); err == nil {
		if !info.IsDir() {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("result cache baseDir %q is not a directory", cleanBase), false, nil)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("result cache baseDir %q has insecure writable permissions %04o", cleanBase, info.Mode().Perm()), false, nil)
		}
	} else if !os.IsNotExist(err) {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("cannot stat result cache baseDir %q: %v", cleanBase, err), false, err)
	}

	c := &ResultCache{
		baseDir:  cleanBase,
		ciMode:   ciMode,
		registry: runner.NewCachePartitionRegistry(),
	}
	c.enabled.Store(enabled)
	return c, nil
}

// Disable activates the kill-switch so every subsequent Lookup becomes a miss.
func (c *ResultCache) Disable() {
	if c != nil {
		c.enabled.Store(false)
	}
}

// Enable clears the kill-switch.
func (c *ResultCache) Enable() {
	if c != nil {
		c.enabled.Store(true)
	}
}

// Enabled reports whether cache lookups are currently enabled.
func (c *ResultCache) Enabled() bool {
	return c != nil && c.enabled.Load()
}

// PartitionDir returns the physical directory for (tier, trustDomain).
func (c *ResultCache) PartitionDir(tier oath.IsolationTier, trustDomain string) string {
	return filepath.Join(c.baseDir, fmt.Sprintf("tier%d", tier), trustDomain)
}

// Store validates, verifies, and atomically persists a DSSE-signed VerifierOutcome
// under the physical partition for (key.ActualTier, key.TrustDomain).
// It refuses AdmissionReceipt/GateEvaluation payloads, Tier 3 mutable caching,
// invalid signatures, failing outcomes, and key-to-outcome mismatches.
func (c *ResultCache) Store(key ResultCacheKey, env *oath.DSSEEnvelope, opts LookupOptions) error {
	if c == nil || !c.Enabled() || opts.NoCache || opts.FreshRequired || opts.UnboundedInputs {
		return nil
	}
	keyDigest, err := key.Digest()
	if err != nil {
		return err
	}
	// Preserve Tier 3 cold starts: never persist mutable verifier results in Tier 3.
	if key.ActualTier == oath.Tier3 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			"Tier 3 preserves cold starts and forbids mutable verifier result cache writes", false, nil)
	}

	partDir, err := c.validatePartition(key.ActualTier, key.TrustDomain, opts.CIMode || c.ciMode, false)
	if err != nil {
		return err
	}

	out, _, err := verifyCachedEnvelope(env, key, opts)
	if err != nil {
		return err
	}
	if out.ActualIsolationTier < key.ActualTier {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation,
			fmt.Sprintf("outcome isolation tier %d below cache key tier %d", out.ActualIsolationTier, key.ActualTier), false, nil)
	}
	if out.DomainVerdict != oath.VerdictPass || !out.ExecutionError.IsExplicitNull() {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"only passing verifier outcomes with explicit null execution_error may be stored in result cache", false, nil)
	}

	if err := os.MkdirAll(partDir, 0o700); err != nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault,
			"create cache partition directory", true, err)
	}
	// Re-verify partition after creation to block race/symlink swap.
	partDir, err = c.validatePartition(key.ActualTier, key.TrustDomain, opts.CIMode || c.ciMode, false)
	if err != nil {
		return err
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	entry := CacheEntry{
		SchemaVersion: ResultCacheEntrySchema,
		KeyDigest:     keyDigest,
		Key:           key.normalizedCopy(),
		Envelope:      *env,
		StoredAt:      now.UTC(),
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	unlock, err := lockPartition(filepath.Join(partDir, ".cache.lock"), true)
	if err != nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "acquire cache partition lock", true, err)
	}
	defer unlock()

	entryPath := filepath.Join(partDir, keyDigest+".json")
	if err := ensureEntryPathSafe(partDir, entryPath); err != nil {
		return err
	}
	if err := writeFileAtomic(entryPath, canon, 0o600); err != nil {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault, "write cache entry atomically", true, err)
	}
	return nil
}

// Lookup fetches and fully re-verifies a cached signed VerifierOutcome.
// Bypasses immediately when disabled, NoCache, FreshRequired, or UnboundedInputs.
// Returns an error on physical isolation violations (symlink escapes, writable dirs,
// local user caches in CI, or cross-partition overlap).
func (c *ResultCache) Lookup(key ResultCacheKey, opts LookupOptions) (*LookupResult, error) {
	if c == nil || !c.Enabled() {
		return &LookupResult{Hit: false, ColdBuild: true, MissReason: "cache_disabled"}, nil
	}
	if opts.NoCache {
		return &LookupResult{Hit: false, ColdBuild: true, MissReason: "no_cache"}, nil
	}
	if opts.FreshRequired {
		return &LookupResult{Hit: false, ColdBuild: true, MissReason: "fresh_required"}, nil
	}
	if opts.UnboundedInputs {
		return &LookupResult{Hit: false, ColdBuild: true, MissReason: "unbounded_inputs"}, nil
	}

	keyDigest, err := key.Digest()
	if err != nil {
		return nil, err
	}

	partDir, err := c.validatePartition(key.ActualTier, key.TrustDomain, opts.CIMode || c.ciMode, false)
	if err != nil {
		return nil, err
	}

	// Tier 3 preserves cold starts; never serve hits from mutable verifier result caches.
	if key.ActualTier == oath.Tier3 || opts.RequiredTier == oath.Tier3 {
		return &LookupResult{Hit: false, ColdBuild: true, KeyDigest: keyDigest, MissReason: "tier3_cold_start"}, nil
	}

	// Fail closed if caller did not supply live salt / observable digest expectations.
	if strings.TrimSpace(opts.ExpectedSalt) == "" {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonSaltMismatch}, nil
	}
	if strings.TrimSpace(opts.ExpectedObservableDigest) == "" {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonObservableInputsMismatch}, nil
	}
	if key.Salt != opts.ExpectedSalt {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonSaltMismatch}, nil
	}
	if key.ObservableInputsDigest != opts.ExpectedObservableDigest {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonObservableInputsMismatch}, nil
	}

	if _, err := os.Stat(partDir); os.IsNotExist(err) {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: "not_found"}, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	unlock, err := lockPartition(filepath.Join(partDir, ".cache.lock"), false)
	if err != nil {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonInfraFault}, nil
	}
	defer unlock()

	entryPath := filepath.Join(partDir, keyDigest+".json")
	if err := ensureEntryPathSafe(partDir, entryPath); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(entryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: "not_found"}, nil
		}
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: "read_error"}, nil
	}

	var entry CacheEntry
	if err := receipt.DecodeStrictJSON(raw, &entry); err != nil {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonInvalidSignatureOrSchema}, nil
	}
	if entry.SchemaVersion != ResultCacheEntrySchema {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonInvalidSignatureOrSchema}, nil
	}
	if entry.KeyDigest != keyDigest {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonObservableInputsMismatch}, nil
	}
	storedDigest, err := entry.Key.Digest()
	if err != nil || storedDigest != keyDigest {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonObservableInputsMismatch}, nil
	}
	if entry.Key.TrustDomain != key.TrustDomain || entry.Key.ActualTier != key.ActualTier {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			"cached entry partition identity does not match requested (tier, trust_domain)", false, nil)
	}
	if entry.Key.Salt != opts.ExpectedSalt {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonSaltMismatch}, nil
	}

	out, signer, err := verifyCachedEnvelope(&entry.Envelope, key, opts)
	if err != nil {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: extractReason(err)}, nil
	}
	if out.ActualIsolationTier < opts.RequiredTier {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonUnverifiedIsolation}, nil
	}
	if opts.RequiredTier >= oath.Tier2 && !out.ActualIsolationProps.VerifiedTier2() {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonUnverifiedIsolation}, nil
	}
	if opts.ExpectedPolicyDigest != "" && out.PolicyDigest != opts.ExpectedPolicyDigest {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonPolicyViolation}, nil
	}
	if opts.ExpectedSpecIdentity != "" && out.SpecIdentity != opts.ExpectedSpecIdentity {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonSpecMismatch}, nil
	}
	if opts.ExpectedManifestDigest != "" && out.ManifestDigest != opts.ExpectedManifestDigest {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonObservableInputsMismatch}, nil
	}
	if out.DomainVerdict != oath.VerdictPass {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonRequiredCaseFailed}, nil
	}
	if !out.ExecutionError.IsExplicitNull() {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonIncompleteExecution}, nil
	}
	if !out.Complete {
		return &LookupResult{Hit: false, KeyDigest: keyDigest, MissReason: oath.ReasonIncompleteExecution}, nil
	}

	return &LookupResult{
		Hit:       true,
		ColdBuild: false,
		Outcome:   out,
		Signer:    signer,
		KeyDigest: keyDigest,
	}, nil
}

func (c *ResultCache) validatePartition(tier oath.IsolationTier, trustDomain string, ciMode, noCache bool) (string, error) {
	partDir := c.PartitionDir(tier, trustDomain)
	if err := runner.ValidateCacheConfig(tier, trustDomain, partDir, ciMode, noCache); err != nil {
		return "", err
	}
	if err := c.registry.Register(tier, trustDomain, partDir, ciMode, noCache); err != nil {
		return "", err
	}
	return partDir, nil
}

func verifyCachedEnvelope(env *oath.DSSEEnvelope, key ResultCacheKey, opts LookupOptions) (*oath.VerifierOutcome, *oath.SignerIdentity, error) {
	if env == nil {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"nil DSSE envelope", false, nil)
	}
	roles := opts.RequiredRoles
	if len(roles) == 0 {
		roles = []string{"verifier"}
	} else {
		for _, r := range roles {
			if !AllowedVerifierRoles[r] {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
					fmt.Sprintf("role %q is not permitted to sign cached verifier outcomes", r), false, nil)
			}
		}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	stmt, signers, err := receipt.VerifyEnvelopeQuorum(env, oath.SSHSIGNamespaceVerifier, opts.AllowedSigners, roles, 1, now)
	if err != nil {
		return nil, nil, err
	}
	// NEVER cache or return AdmissionReceipt / GateEvaluation / Waiver / SpecChange!
	if stmt.PredicateType != oath.PredicateTypeVerifierOutcome {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("result cache accepts only %q, got %q", oath.PredicateTypeVerifierOutcome, stmt.PredicateType), false, nil)
	}

	out, err := receipt.ValidateVerifierOutcome(stmt.Predicate, opts.ExpectedSalt, opts.ExpectedObservableDigest)
	if err != nil {
		return nil, nil, err
	}
	// Confirm in-toto subject sha256 binds manifest_digest (prevents subject substitution).
	subjectMatched := false
	for _, subj := range stmt.Subject {
		if subj.Digest["sha256"] == out.ManifestDigest {
			subjectMatched = true
			break
		}
	}
	if !subjectMatched {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"in-toto statement subject sha256 does not match outcome manifest_digest", false, nil)
	}

	// Verify signed outcome matches canonical cache key fields (prevents key-confusion poisoning).
	if err := checkOutcomeMatchesKey(out, key); err != nil {
		return nil, nil, err
	}

	signer := signers[0]
	return out, &signer, nil
}

func checkOutcomeMatchesKey(out *oath.VerifierOutcome, key ResultCacheKey) error {
	if out.Salt != key.Salt {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSaltMismatch, "outcome salt does not match cache key", false, nil)
	}
	if out.ProjectID != key.ProjectID ||
		out.TrustDomain != key.TrustDomain ||
		out.ActualIsolationTier != key.ActualTier ||
		out.SubjectKind != key.SubjectKind ||
		out.ManifestDigest != key.ManifestDigest ||
		out.ObservableInputsDigest != key.ObservableInputsDigest ||
		out.ObligationRevision != key.ObligationRevision ||
		out.Purpose != key.Purpose ||
		out.DependencyManifestDigest != key.DependencyManifestDigest ||
		out.PolicyDigest != key.ApplicablePolicyDigest ||
		out.SpecIdentity != key.ApplicableSpecIdentity ||
		out.VerifierID != key.VerifierID ||
		out.VerifierBinaryDigest != key.VerifierBinaryDigest ||
		out.CheckerDigest != key.CheckerDigest ||
		out.InvocationDigest != key.InvocationDigest ||
		out.EnvironmentDigest != key.EnvironmentDigest ||
		out.Platform != key.Platform ||
		out.Profile != key.Profile ||
		out.Bounds != key.Bounds ||
		out.Seed != key.Seed {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch,
			"signed verifier outcome fields do not match canonical cache key", false, nil)
	}
	if key.AllowedAssumptions != nil && len(out.ObservedAssumptions) > 0 {
		for _, a := range out.ObservedAssumptions {
			if !slices.Contains(key.AllowedAssumptions, a) {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade,
					fmt.Sprintf("observed assumption %q not permitted by cache key allowed_assumptions", a), false, nil)
			}
		}
	}
	return nil
}

func resolveBaseDir(cleanBase string) (string, error) {
	cur := cleanBase
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			full := filepath.Clean(resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				full = filepath.Join(full, tail[i])
			}
			return full, nil
		}
		if !os.IsNotExist(err) {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cannot resolve cache baseDir %q: %v", cleanBase, err), false, err)
		}
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cache baseDir %q contains dangling symlink %q", cleanBase, cur), false, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cannot resolve ancestor for cache baseDir %q", cleanBase), false, err)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isLocalCacheDir(cleanDir string) bool {
	lower := strings.ToLower(cleanDir)
	if strings.Contains(lower, "/.cache") || strings.Contains(lower, "/appdata/local") ||
		strings.Contains(lower, "/go/pkg/mod") || strings.Contains(lower, "/library/caches") ||
		strings.HasPrefix(lower, "/home/") || strings.HasPrefix(lower, "/users/") || strings.HasPrefix(lower, "/root/.") {
		return true
	}
	if ucd, err := os.UserCacheDir(); err == nil && ucd != "" {
		u := strings.ToLower(filepath.Clean(ucd))
		if lower == u || strings.HasPrefix(lower, u+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func ensureEntryPathSafe(partDir, entryPath string) error {
	resolvedPart, err := filepath.EvalSymlinks(partDir)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("cannot resolve partition directory %q: %v", partDir, err), false, err)
	}
	if info, lerr := os.Lstat(entryPath); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cache entry %q must not be a symlink", entryPath), false, nil)
		}
		resolvedEntry, err := filepath.EvalSymlinks(entryPath)
		if err != nil {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cannot resolve cache entry %q: %v", entryPath, err), false, err)
		}
		rel, err := filepath.Rel(resolvedPart, resolvedEntry)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cache entry %q escapes partition directory %q", entryPath, partDir), false, nil)
		}
	} else if !os.IsNotExist(lerr) {
		return oath.NewGateError(oath.StatusInconclusive, oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("cannot lstat cache entry %q: %v", entryPath, lerr), false, lerr)
	}
	return nil
}

func lockPartition(lockPath string, exclusive bool) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), mode); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".oath-cache-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func extractReason(err error) string {
	var ge *oath.GateError
	if errors.As(err, &ge) {
		return ge.ReasonCode
	}
	return oath.ReasonInvalidSignatureOrSchema
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ComputeSHA256Hex computes the lowercase hex SHA-256 digest of raw bytes.
func ComputeSHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
