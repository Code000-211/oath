// Package provenance implements the opt-in Phase 4 cross-job signed build
// provenance verifier with explicit machine-verified producer mappings,
// complete archive manifest coverage, dedicated provenance predicate/namespace,
// and Tier 3 cold-start enforcement (R31).
package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// SchemaVersionProvenance identifies the canonical oath build provenance schema.
	SchemaVersionProvenance = "oath.provenance/v1"
)

// AllowedProducerRoles defines roles permitted to sign build provenance envelopes.
var AllowedProducerRoles = map[string]bool{
	"verifier":   true,
	"publisher":  true,
	"maintainer": true,
	"owner":      true,
	"security":   true,
}

// AllowedHumanSignerRoles defines human roles required for Tier 3 immutable base image layers.
var AllowedHumanSignerRoles = map[string]bool{
	"publisher":  true,
	"maintainer": true,
	"owner":      true,
	"security":   true,
}

// allowedArchiveModes strictly allowlists POSIX/Git modes for imported archive members.
var allowedArchiveModes = map[string]bool{
	"100644": true,
	"0644":   true,
	"100755": true,
	"0755":   true,
	"120000": true,
}

// ArchiveMember captures one member entry of an imported build archive for
// complete manifest coverage verification (eliminating extraction differentials).
type ArchiveMember struct {
	Path          string       `json:"path"`
	Mode          string       `json:"mode"`
	Size          oath.Counter `json:"size"`
	SHA256        string       `json:"sha256"`
	SymlinkTarget string       `json:"symlink_target,omitempty"`
}

// ProducerMapping defines an explicit, machine-verified field mapping for a
// qualified build producer. Standard labels such as "SLSA v1.0" are NEVER
// trusted on their own without a verified ProducerMapping entry.
type ProducerMapping struct {
	ProducerID           string   `json:"producer_id"`
	SchemaFormat         string   `json:"schema_format"`
	AllowedNamespace     string   `json:"allowed_namespace"`
	AuthorizedRoles      []string `json:"authorized_roles"`
	AuthorizedKeyIDs     []string `json:"authorized_key_ids,omitempty"`
	BuildInputsField     string   `json:"build_inputs_field"`
	InvocationField      string   `json:"invocation_field"`
	EnvironmentField     string   `json:"environment_field"`
	IsolationTierField   string   `json:"isolation_tier_field"`
	TrustDomainField     string   `json:"trust_domain_field"`
	ArchiveManifestField string   `json:"archive_manifest_field"`
	MachineVerified      bool     `json:"machine_verified"`
}

// ProvenanceRecord represents the canonical verified build provenance record.
type ProvenanceRecord struct {
	SchemaVersion        string                   `json:"schema_version"`
	ProducerID           string                   `json:"producer_id"`
	StandardClaim        string                   `json:"standard_claim,omitempty"`
	ProjectID            string                   `json:"project_id"`
	Profile              string                   `json:"profile"`
	Purpose              string                   `json:"purpose"`
	ArtifactName         string                   `json:"artifact_name"`
	ArtifactSHA256       string                   `json:"artifact_sha256"`
	ArtifactSize         oath.Counter             `json:"artifact_size"`
	BuildInputsDigest    string                   `json:"build_inputs_digest"`
	InvocationDigest     string                   `json:"invocation_digest"`
	EnvironmentDigest    string                   `json:"environment_digest"`
	ActualIsolationTier  oath.IsolationTier       `json:"actual_isolation_tier"`
	ActualIsolationProps oath.IsolationProperties `json:"actual_isolation_props"`
	TrustDomain          string                   `json:"trust_domain"`
	ImmutableBaseLayer   bool                     `json:"immutable_base_layer,omitempty"`
	HumanSigned          bool                     `json:"human_signed,omitempty"`
	ArchiveManifest      []ArchiveMember          `json:"archive_manifest"`
	IssuedAt             time.Time                `json:"issued_at"`
	ExpiresAt            *time.Time               `json:"expires_at,omitempty"`
}

// ImportVerifyRequest provides policy and runtime requirements for verifying a
// cross-job build artifact import (R31).
type ImportVerifyRequest struct {
	Policy                    *oath.Policy
	ProjectID                 string
	Profile                   string
	Purpose                   string
	RequiredTier              oath.IsolationTier
	RequiredTrustDomain       string
	ExpectedBuildInputsDigest string
	ExpectedInvocationDigest  string
	ExpectedEnvironmentDigest string
	FromAgentWritableCache    bool
	AuthenticatedTransport    bool // Informational only: never substitutes for signed provenance.
	ProducerMappings          []ProducerMapping
	AllowedSigners            []oath.SignerIdentity
	Now                       time.Time
}

// SignProvenanceRecord wraps rec in an in-toto Statement using the dedicated
// PredicateTypeProvenance and signs it under SSHSIGNamespaceProvenance.
func SignProvenanceRecord(rec ProvenanceRecord, keyID string, priv any) (*oath.DSSEEnvelope, error) {
	if rec.SchemaVersion != SchemaVersionProvenance {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("invalid provenance schema_version %q, want %q", rec.SchemaVersion, SchemaVersionProvenance), false, nil)
	}
	if !isLowerHex64(rec.ArtifactSHA256) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance artifact_sha256 must be a 64-hex sha256 digest", false, nil)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{Name: rec.ArtifactName, Digest: map[string]string{"sha256": rec.ArtifactSHA256}},
		},
		PredicateType: oath.PredicateTypeProvenance,
		Predicate:     raw,
	}
	return receipt.SignStatement(stmt, oath.SSHSIGNamespaceProvenance, keyID, priv)
}

// VerifyCrossJobImport enforces R31 for opt-in cross-job build provenance imports:
//   - Rejects immediately when policy.AllowCrossJobImport is false (ReasonCrossJobImportUnsupported).
//   - Rejects imports from agent-writable caches regardless of signature (StatusPolicyViolation).
//   - Rejects missing DSSE provenance even over authenticated transport.
//   - Preserves Tier 3 cold starts: rejects mutable imports in Tier 3 unless explicitly
//     human-signed immutable base image layer.
//   - Verifies DSSE signature using dedicated PredicateTypeProvenance and
//     SSHSIGNamespaceProvenance (non-revoked authorized producer role) over exact
//     artifact SHA-256 digest.
//   - Enforces max(req.RequiredTier, req.Policy.HardFloors.MinIsolationTier) and
//     req.Policy.HardFloors.RequireVerifiedTier2.
//   - Verifies complete archive manifest coverage using gitplumb cross-platform
//     collision and iterative component-by-component symlink tree validation.
//   - Verifies explicit machine-verified ProducerMapping, 64-hex build inputs,
//     invocation, environment digests (and optional expected pins), isolation
//     tier/props, trust domain, purpose, project, profile, and expiry.
func VerifyCrossJobImport(
	env *oath.DSSEEnvelope,
	artifactBytes []byte,
	archiveEntries []ArchiveMember,
	req ImportVerifyRequest,
) (*ProvenanceRecord, error) {
	if req.Policy == nil || !req.Policy.AllowCrossJobImport {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCrossJobImportUnsupported,
			"cross-job build provenance import is disabled by policy", false, nil)
	}
	if req.FromAgentWritableCache {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			"cross-job imports from agent-writable caches are strictly forbidden regardless of signature", false, nil)
	}
	if env == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"missing DSSE build provenance envelope (authenticated transport never substitutes for signed provenance)", false, nil)
	}
	if len(req.AllowedSigners) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"allowed signers must not be empty for cross-job provenance verification", false, nil)
	}
	if len(req.ProducerMappings) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
			"explicit machine-verified producer mapping is required (standard labels alone are never trusted)", false, nil)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	// Verify DSSE envelope strictly against dedicated provenance predicate type & namespace.
	stmt, signer, usedNS, err := verifyProvenanceEnvelope(env, req.AllowedSigners, now)
	if err != nil {
		return nil, err
	}

	// Verify explicit producer mapping fields exist in raw predicate JSON before decoding.
	var rawFields map[string]json.RawMessage
	if err := receipt.DecodeStrictJSON(stmt.Predicate, &rawFields); err != nil {
		return nil, err
	}

	var rec ProvenanceRecord
	if err := receipt.DecodeStrictJSON(stmt.Predicate, &rec); err != nil {
		return nil, err
	}
	if rec.SchemaVersion != SchemaVersionProvenance {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("invalid provenance schema_version %q, want %q", rec.SchemaVersion, SchemaVersionProvenance), false, nil)
	}

	mapping, err := findQualifiedProducerMapping(req.ProducerMappings, rec.ProducerID, rec.SchemaVersion, usedNS, signer, rawFields)
	if err != nil {
		return nil, err
	}
	_ = mapping

	// Verify exact artifact SHA-256 digest and size against both signed record and in-toto subject.
	sum := sha256.Sum256(artifactBytes)
	actualSHA := hex.EncodeToString(sum[:])
	if !isLowerHex64(rec.ArtifactSHA256) || rec.ArtifactSHA256 != actualSHA {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("artifact sha256 mismatch: signed %q vs actual %q", rec.ArtifactSHA256, actualSHA), false, nil)
	}
	if uint64(rec.ArtifactSize) != uint64(len(artifactBytes)) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("artifact size mismatch: signed %d vs actual %d", rec.ArtifactSize, len(artifactBytes)), false, nil)
	}
	subjectMatched := false
	for _, subj := range stmt.Subject {
		if subj.Digest["sha256"] == actualSHA {
			if rec.ArtifactName == "" || subj.Name == rec.ArtifactName {
				subjectMatched = true
				break
			}
		}
	}
	if !subjectMatched {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"in-toto statement subject does not match artifact name and sha256 digest", false, nil)
	}

	// Verify mandatory 64-hex build inputs, invocation, environment digests, and metadata bindings.
	if !isLowerHex64(rec.BuildInputsDigest) ||
		!isLowerHex64(rec.InvocationDigest) ||
		!isLowerHex64(rec.EnvironmentDigest) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record build_inputs_digest, invocation_digest, and environment_digest must be valid 64-hex sha256 digests", false, nil)
	}
	if strings.TrimSpace(rec.TrustDomain) == "" ||
		strings.TrimSpace(rec.ProjectID) == "" ||
		strings.TrimSpace(rec.Profile) == "" ||
		strings.TrimSpace(rec.Purpose) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record missing mandatory trust domain, project, profile, or purpose fields", false, nil)
	}
	if req.ExpectedBuildInputsDigest != "" && rec.BuildInputsDigest != req.ExpectedBuildInputsDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch,
			"provenance build_inputs_digest does not match expected pin", false, nil)
	}
	if req.ExpectedInvocationDigest != "" && rec.InvocationDigest != req.ExpectedInvocationDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch,
			"provenance invocation_digest does not match expected pin", false, nil)
	}
	if req.ExpectedEnvironmentDigest != "" && rec.EnvironmentDigest != req.ExpectedEnvironmentDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonObservableInputsMismatch,
			"provenance environment_digest does not match expected pin", false, nil)
	}
	if req.ProjectID != "" && rec.ProjectID != req.ProjectID {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("provenance project_id mismatch: got %q, want %q", rec.ProjectID, req.ProjectID), false, nil)
	}
	if req.Policy.ProjectID != "" && rec.ProjectID != req.Policy.ProjectID {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("provenance project_id %q does not match policy project_id %q", rec.ProjectID, req.Policy.ProjectID), false, nil)
	}
	if req.Profile != "" && rec.Profile != req.Profile {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("provenance profile mismatch: got %q, want %q", rec.Profile, req.Profile), false, nil)
	}
	if req.Purpose != "" && rec.Purpose != req.Purpose {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("provenance purpose mismatch: got %q, want %q", rec.Purpose, req.Purpose), false, nil)
	}
	if req.RequiredTrustDomain != "" && rec.TrustDomain != req.RequiredTrustDomain {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("provenance trust_domain mismatch: got %q, want %q", rec.TrustDomain, req.RequiredTrustDomain), false, nil)
	}

	// Verify validity window (fail closed if missing IssuedAt, future-dated, missing ExpiresAt, or expired).
	if rec.IssuedAt.IsZero() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record issued_at must be set", false, nil)
	}
	if now.Before(rec.IssuedAt) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record issued_at is in the future", false, nil)
	}
	if rec.ExpiresAt == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record must declare explicit expires_at", false, nil)
	}
	if !rec.ExpiresAt.After(rec.IssuedAt) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record expires_at must be after issued_at", false, nil)
	}
	if !now.Before(*rec.ExpiresAt) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverExpired,
			"provenance record has expired", false, nil)
	}

	// Enforce effective tier = max(req.RequiredTier, policy.HardFloors.MinIsolationTier)
	// and policy.HardFloors.RequireVerifiedTier2.
	effTier := req.RequiredTier
	if req.Policy.HardFloors.MinIsolationTier > effTier {
		effTier = req.Policy.HardFloors.MinIsolationTier
	}
	requireTier2 := effTier >= oath.Tier2 || req.Policy.HardFloors.RequireVerifiedTier2

	if rec.ActualIsolationTier < effTier {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation,
			fmt.Sprintf("provenance isolation tier %d below required %d", rec.ActualIsolationTier, effTier), false, nil)
	}
	if requireTier2 && !rec.ActualIsolationProps.VerifiedTier2() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation,
			"provenance record lacks verified Tier 2 isolation properties", false, nil)
	}
	// Preserve Tier 3 cold starts: reject mutable cross-job build imports unless
	// explicitly human-signed immutable base image layer!
	if effTier == oath.Tier3 {
		if !rec.ActualIsolationProps.VerifiedTier3() {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation,
				"provenance record lacks verified Tier 3 isolation properties", false, nil)
		}
		if !rec.ImmutableBaseLayer || !rec.HumanSigned || !AllowedHumanSignerRoles[signer.Role] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				"Tier 3 preserves cold starts: mutable cross-job build imports are rejected unless human-signed immutable base image layer", false, nil)
		}
	}

	// Require non-empty archive_manifest when artifact bytes are present.
	if len(artifactBytes) > 0 && (len(rec.ArchiveManifest) == 0 || len(archiveEntries) == 0) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"non-empty artifact requires non-empty attested and actual archive_manifest", false, nil)
	}

	// Complete archive manifest coverage verification.
	if err := verifyArchiveManifestCoverage(rec.ArchiveManifest, archiveEntries); err != nil {
		return nil, err
	}

	return &rec, nil
}

func verifyProvenanceEnvelope(env *oath.DSSEEnvelope, allowed []oath.SignerIdentity, now time.Time) (*oath.InTotoStatement, *oath.SignerIdentity, string, error) {
	roles := []string{"verifier", "publisher", "maintainer", "owner", "security"}
	stmt, signers, err := receipt.VerifyEnvelopeQuorum(env, oath.SSHSIGNamespaceProvenance, allowed, roles, 1, now)
	if err != nil {
		return nil, nil, "", err
	}
	if stmt.PredicateType != oath.PredicateTypeProvenance {
		return nil, nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("provenance requires predicateType %q, got %q", oath.PredicateTypeProvenance, stmt.PredicateType), false, nil)
	}
	s := signers[0]
	return stmt, &s, oath.SSHSIGNamespaceProvenance, nil
}

func findQualifiedProducerMapping(
	mappings []ProducerMapping,
	producerID string,
	schemaVersion string,
	usedNS string,
	signer *oath.SignerIdentity,
	rawFields map[string]json.RawMessage,
) (*ProducerMapping, error) {
	if strings.TrimSpace(producerID) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record missing producer_id", false, nil)
	}
	var matched *ProducerMapping
	for i := range mappings {
		if mappings[i].ProducerID == producerID {
			matched = &mappings[i]
			break
		}
	}
	if matched == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
			fmt.Sprintf("unqualified provenance producer %q (standard name claims alone are never trusted)", producerID), false, nil)
	}
	if !matched.MachineVerified {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
			fmt.Sprintf("producer mapping %q is not machine-verified", producerID), false, nil)
	}
	if matched.SchemaFormat != schemaVersion {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("producer mapping %q schema_format %q does not match provenance schema_version %q", producerID, matched.SchemaFormat, schemaVersion), false, nil)
	}
	if matched.AllowedNamespace != oath.SSHSIGNamespaceProvenance {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
			fmt.Sprintf("producer mapping %q must use namespace %q, got %q", producerID, oath.SSHSIGNamespaceProvenance, matched.AllowedNamespace), false, nil)
	}
	if matched.AllowedNamespace != usedNS {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("producer %q requires namespace %q, got %q", producerID, matched.AllowedNamespace, usedNS), false, nil)
	}
	if len(matched.AuthorizedRoles) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
			fmt.Sprintf("producer mapping %q must declare non-empty authorized_roles allowlist", producerID), false, nil)
	}
	for _, r := range matched.AuthorizedRoles {
		if !AllowedProducerRoles[r] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
				fmt.Sprintf("producer mapping %q contains unauthorized role %q", producerID, r), false, nil)
		}
	}
	if !slices.Contains(matched.AuthorizedRoles, signer.Role) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("signer role %q not authorized for producer %q", signer.Role, producerID), false, nil)
	}
	if len(matched.AuthorizedKeyIDs) > 0 && !slices.Contains(matched.AuthorizedKeyIDs, signer.KeyID) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("signer key_id %q not pinned in producer mapping %q", signer.KeyID, producerID), false, nil)
	}

	requiredMapped := []string{
		matched.BuildInputsField,
		matched.InvocationField,
		matched.EnvironmentField,
		matched.IsolationTierField,
		matched.TrustDomainField,
		matched.ArchiveManifestField,
	}
	for _, fieldName := range requiredMapped {
		if strings.TrimSpace(fieldName) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
				fmt.Sprintf("producer mapping %q has empty required field mapping", producerID), false, nil)
		}
		rawVal, ok := rawFields[fieldName]
		if !ok || isEmptyJSONValue(rawVal) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("provenance predicate missing or empty mapped required field %q for producer %q", fieldName, producerID), false, nil)
		}
	}
	return matched, nil
}

func isEmptyJSONValue(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	switch trimmed {
	case "", "null", `""`, "[]", "{}":
		return true
	}
	return false
}

func verifyArchiveManifestCoverage(attested, actual []ArchiveMember) error {
	attMap, attSymlinks, err := indexAndValidateArchive(attested, "attested")
	if err != nil {
		return err
	}
	actMap, actSymlinks, err := indexAndValidateArchive(actual, "actual")
	if err != nil {
		return err
	}

	// Component-by-component tree-wide symlink validation (catches chained dir-prefix escapes).
	if badP, badT, detail, ok := gitplumb.ValidateSymlinkTree(attSymlinks); !ok {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("attested archive symlink %q -> %q invalid: %s", badP, badT, detail), false, nil)
	}
	if badP, badT, detail, ok := gitplumb.ValidateSymlinkTree(actSymlinks); !ok {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("actual archive symlink %q -> %q invalid: %s", badP, badT, detail), false, nil)
	}

	// Complete bidirectional 1:1 coverage check.
	if len(attMap) != len(actMap) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("archive manifest entry count mismatch: attested %d vs actual %d", len(attMap), len(actMap)), false, nil)
	}
	for p, want := range attMap {
		got, ok := actMap[p]
		if !ok {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("attested archive member %q missing from actual archive", p), false, nil)
		}
		if got.Mode != want.Mode || got.Size != want.Size || got.SHA256 != want.SHA256 || got.SymlinkTarget != want.SymlinkTarget {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("archive member %q metadata/digest mismatch between attested manifest and actual archive", p), false, nil)
		}
	}
	return nil
}

func indexAndValidateArchive(entries []ArchiveMember, label string) (map[string]ArchiveMember, map[string]string, error) {
	byPath := make(map[string]ArchiveMember, len(entries))
	canonFiles := make(map[string]string, len(entries))
	canonDirs := make(map[string]string) // canonical dir prefix -> original dir spelling
	symlinks := make(map[string]string)
	canonSymlinks := make(map[string]string)

	for _, e := range entries {
		if err := validateArchiveMemberPath(e.Path, label); err != nil {
			return nil, nil, err
		}
		if _, dup := byPath[e.Path]; dup {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("duplicate %s archive path %q", label, e.Path), false, nil)
		}
		canonPath := gitplumb.CanonicalCollisionKey(e.Path)
		if prev, dup := canonFiles[canonPath]; dup {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("colliding %s archive paths %q and %q", label, prev, e.Path), false, nil)
		}
		// File-vs-directory collision: existing directory prefix matches this member's canonical key.
		if prevDir, isDir := canonDirs[canonPath]; isDir {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("file-vs-directory collision in %s archive between %q and directory %q", label, e.Path, prevDir), false, nil)
		}
		canonFiles[canonPath] = e.Path

		// Validate parent directories for canonical collisions and file-vs-dir collisions.
		parts := strings.Split(e.Path, "/")
		for i := 1; i < len(parts); i++ {
			dirOrig := strings.Join(parts[:i], "/")
			dirCanon := gitplumb.CanonicalCollisionKey(dirOrig)
			if prevFile, isFile := canonFiles[dirCanon]; isFile {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("file-vs-directory collision in %s archive between file %q and parent dir of %q", label, prevFile, e.Path), false, nil)
			}
			if prevDir, exists := canonDirs[dirCanon]; exists && prevDir != dirOrig {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("parent-directory collision in %s archive between %q and %q", label, prevDir, dirOrig), false, nil)
			}
			canonDirs[dirCanon] = dirOrig
		}

		if !isLowerHex64(e.SHA256) {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("%s archive member %q missing valid 64-hex sha256", label, e.Path), false, nil)
		}
		if !allowedArchiveModes[e.Mode] {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("%s archive member %q uses disallowed mode %q", label, e.Path, e.Mode), false, nil)
		}
		if e.Mode == "120000" {
			if e.SymlinkTarget == "" || hasControlChars(e.SymlinkTarget) {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("%s archive symlink %q missing or invalid target", label, e.Path), false, nil)
			}
			if gitplumb.IsEscapingSymlinkTarget(e.Path, e.SymlinkTarget) {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("%s archive symlink %q escapes root via target %q", label, e.Path, e.SymlinkTarget), false, nil)
			}
			symlinks[e.Path] = e.SymlinkTarget
			canonSymlinks[canonPath] = e.Path
		} else if e.SymlinkTarget != "" {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("%s archive non-symlink member %q must not specify symlink_target", label, e.Path), false, nil)
		}
		byPath[e.Path] = e
	}

	// Reject any regular file or symlink whose ancestor directory path is a symlink.
	for _, e := range entries {
		parts := strings.Split(e.Path, "/")
		for i := 1; i < len(parts); i++ {
			dirCanon := gitplumb.CanonicalCollisionKey(strings.Join(parts[:i], "/"))
			if symPath, isSym := canonSymlinks[dirCanon]; isSym {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("%s archive member %q traverses symlink ancestor directory %q", label, e.Path, symPath), false, nil)
			}
		}
	}

	return byPath, symlinks, nil
}

func validateArchiveMemberPath(p, label string) error {
	if gitplumb.IsEscapingRelPath(p) || hasControlChars(p) || strings.HasSuffix(p, "/") {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("invalid or escaping %s archive path %q", label, p), false, nil)
	}
	return nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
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
