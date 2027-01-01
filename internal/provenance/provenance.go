// Package provenance implements the opt-in Phase 4 cross-job signed build
// provenance verifier with explicit machine-verified producer mappings,
// complete archive manifest coverage, and Tier 3 cold-start enforcement (R31).
package provenance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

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
	Policy                 *oath.Policy
	ProjectID              string
	Profile                string
	Purpose                string
	RequiredTier           oath.IsolationTier
	RequiredTrustDomain    string
	FromAgentWritableCache bool
	AuthenticatedTransport bool // Informational only: never substitutes for signed provenance.
	ProducerMappings       []ProducerMapping
	AllowedSigners         []oath.SignerIdentity
	Now                    time.Time
}

// VerifyCrossJobImport enforces R31 for opt-in cross-job build provenance imports:
//   - Rejects immediately when policy.AllowCrossJobImport is false (ReasonCrossJobImportUnsupported).
//   - Rejects imports from agent-writable caches regardless of signature (StatusPolicyViolation).
//   - Rejects missing DSSE provenance even over authenticated transport.
//   - Preserves Tier 3 cold starts: rejects mutable imports in Tier 3 unless explicitly
//     human-signed immutable base image layer.
//   - Verifies DSSE signature (namespace oath-verifier-v1 or oath-admission-v1, non-revoked
//     authorized producer role) over exact artifact SHA-256 digest.
//   - Verifies complete archive manifest coverage (unique paths, no traversal, no escaping
//     symlinks, exact mode/size/digest parity).
//   - Verifies explicit machine-verified ProducerMapping, build inputs, invocation,
//     environment, isolation tier/props, trust domain, purpose, project, profile, and expiry.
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

	// Verify DSSE envelope against allowed namespaces (oath-verifier-v1 or oath-admission-v1).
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

	mapping, err := findQualifiedProducerMapping(req.ProducerMappings, rec.ProducerID, usedNS, signer, rawFields)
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

	// Verify mandatory build inputs, invocation, environment, and metadata bindings.
	if strings.TrimSpace(rec.BuildInputsDigest) == "" ||
		strings.TrimSpace(rec.InvocationDigest) == "" ||
		strings.TrimSpace(rec.EnvironmentDigest) == "" ||
		strings.TrimSpace(rec.TrustDomain) == "" ||
		strings.TrimSpace(rec.ProjectID) == "" ||
		strings.TrimSpace(rec.Profile) == "" ||
		strings.TrimSpace(rec.Purpose) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"provenance record missing mandatory build input, invocation, environment, trust domain, project, profile, or purpose fields", false, nil)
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
	if !now.Before(*rec.ExpiresAt) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverExpired,
			"provenance record has expired", false, nil)
	}

	// Verify actual isolation tier and verified properties.
	if rec.ActualIsolationTier < req.RequiredTier {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation,
			fmt.Sprintf("provenance isolation tier %d below required %d", rec.ActualIsolationTier, req.RequiredTier), false, nil)
	}
	if req.RequiredTier >= oath.Tier2 && !rec.ActualIsolationProps.VerifiedTier2() {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation,
			"provenance record lacks verified Tier 2 isolation properties", false, nil)
	}
	// Preserve Tier 3 cold starts: reject mutable cross-job build imports unless
	// explicitly human-signed immutable base image layer!
	if req.RequiredTier == oath.Tier3 {
		if !rec.ActualIsolationProps.VerifiedTier3() {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonUnverifiedIsolation,
				"provenance record lacks verified Tier 3 isolation properties", false, nil)
		}
		if !rec.ImmutableBaseLayer || !rec.HumanSigned || !AllowedHumanSignerRoles[signer.Role] {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation,
				"Tier 3 preserves cold starts: mutable cross-job build imports are rejected unless human-signed immutable base image layer", false, nil)
		}
	}

	// Complete archive manifest coverage verification.
	if err := verifyArchiveManifestCoverage(rec.ArchiveManifest, archiveEntries); err != nil {
		return nil, err
	}

	return &rec, nil
}

func verifyProvenanceEnvelope(env *oath.DSSEEnvelope, allowed []oath.SignerIdentity, now time.Time) (*oath.InTotoStatement, *oath.SignerIdentity, string, error) {
	roles := []string{"verifier", "publisher", "maintainer", "owner", "security"}
	namespaces := []string{oath.SSHSIGNamespaceVerifier, oath.SSHSIGNamespaceAdmission}

	var lastErr error
	for _, ns := range namespaces {
		stmt, signers, err := receipt.VerifyEnvelopeQuorum(env, ns, allowed, roles, 1, now)
		if err == nil {
			// Verify predicateType aligns with allowed provenance namespaces.
			if stmt.PredicateType != oath.PredicateTypeVerifierOutcome && stmt.PredicateType != oath.PredicateTypeAdmission {
				return nil, nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
					fmt.Sprintf("unsupported provenance predicateType %q", stmt.PredicateType), false, nil)
			}
			s := signers[0]
			return stmt, &s, ns, nil
		}
		lastErr = err
	}
	return nil, nil, "", lastErr
}

func findQualifiedProducerMapping(
	mappings []ProducerMapping,
	producerID string,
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
	if matched.AllowedNamespace != oath.SSHSIGNamespaceVerifier && matched.AllowedNamespace != oath.SSHSIGNamespaceAdmission {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonOracleNotQualified,
			fmt.Sprintf("producer mapping %q has invalid namespace %q", producerID, matched.AllowedNamespace), false, nil)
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
		if !ok || strings.TrimSpace(string(rawVal)) == "" || strings.TrimSpace(string(rawVal)) == "null" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("provenance predicate missing mapped required field %q for producer %q", fieldName, producerID), false, nil)
		}
	}
	return matched, nil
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

	// Verify symlink targets do not escape archive root (including chained symlinks).
	for p, tgt := range attSymlinks {
		if err := validateArchiveSymlink(p, tgt, attSymlinks); err != nil {
			return err
		}
	}
	for p, tgt := range actSymlinks {
		if err := validateArchiveSymlink(p, tgt, actSymlinks); err != nil {
			return err
		}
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
	folded := make(map[string]string, len(entries))
	symlinks := make(map[string]string)

	for _, e := range entries {
		if err := validateArchiveMemberPath(e.Path, label); err != nil {
			return nil, nil, err
		}
		if _, dup := byPath[e.Path]; dup {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("duplicate %s archive path %q", label, e.Path), false, nil)
		}
		key := strings.ToLower(e.Path)
		if prev, dup := folded[key]; dup {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("case-colliding %s archive paths %q and %q", label, prev, e.Path), false, nil)
		}
		folded[key] = e.Path

		if !isLowerHex64(e.SHA256) {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("%s archive member %q missing valid 64-hex sha256", label, e.Path), false, nil)
		}
		if strings.TrimSpace(e.Mode) == "" {
			return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("%s archive member %q missing mode", label, e.Path), false, nil)
		}
		isLink := e.Mode == "120000" || e.SymlinkTarget != ""
		if isLink {
			if e.SymlinkTarget == "" {
				return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
					fmt.Sprintf("%s archive symlink %q missing target", label, e.Path), false, nil)
			}
			symlinks[e.Path] = e.SymlinkTarget
		}
		byPath[e.Path] = e
	}
	return byPath, symlinks, nil
}

func validateArchiveMemberPath(p, label string) error {
	if p == "" || strings.IndexByte(p, 0) >= 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("empty or NUL-containing %s archive path", label), false, nil)
	}
	if strings.ContainsRune(p, '\\') || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
			fmt.Sprintf("invalid %s archive path %q", label, p), false, nil)
	}
	parts := strings.Split(p, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("traversal or non-canonical segment in %s archive path %q", label, p), false, nil)
		}
	}
	return nil
}

func validateArchiveSymlink(linkPath, target string, allLinks map[string]string) error {
	curPath := linkPath
	curTarget := target
	visited := make(map[string]bool)

	for hop := 0; hop < 32; hop++ {
		if visited[curPath] {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("cyclic symlink %q in archive", linkPath), false, nil)
		}
		visited[curPath] = true

		if curTarget == "" || strings.IndexByte(curTarget, 0) >= 0 || strings.ContainsRune(curTarget, '\\') || strings.HasPrefix(curTarget, "/") {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("archive symlink %q escapes root via target %q", linkPath, curTarget), false, nil)
		}
		dir := path.Dir(curPath)
		if dir == "." {
			dir = ""
		}
		joined := path.Join(dir, curTarget)
		cleaned := path.Clean(joined)
		if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("archive symlink %q escapes archive root (resolves to %q)", linkPath, cleaned), false, nil)
		}
		// Check chained symlink prefixes as well.
		nextTarget, isChained := allLinks[cleaned]
		if !isChained {
			return nil
		}
		curPath = cleaned
		curTarget = nextTarget
	}
	return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
		fmt.Sprintf("archive symlink %q exceeded hop limit", linkPath), false, nil)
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
