package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// allowedAdmissionRoles is the strict publisher/gate role allowlist for DSSE-signed
// AdmissionReceipt envelopes accepted by `oath publish` (P0-11).
// Never includes "agent" or "untrusted".
var allowedAdmissionRoles = []string{"publisher", "ci-gate", "gate", "admin", "maintainer"}

const (
	defaultTargetRef   = "refs/heads/main"
	policyRelPath      = ".oath/policy.json"
	signersRelPath     = ".oath/allowed_signers"
	revocationsRelPath = ".oath/revocations"
	oraclesRelPath     = ".oath/oracles.json"
	maxInputFileBytes  = 16 * 1024 * 1024 // 16 MiB
	maxSpecStdinBytes  = 1 * 1024 * 1024  // 1 MiB
	maxJSONOutputBytes = 1 * 1024 * 1024
)

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

func defaultPlatform() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

func logDiag(stderr io.Writer, quiet bool, format string, args ...any) {
	if quiet {
		return
	}
	fmt.Fprintf(stderr, "oath: "+format+"\n", args...)
}

func emitJSON(stdout io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	canon, err := receipt.CanonicalizeJSON(data)
	if err != nil {
		canon = data
	}
	if len(canon) > maxJSONOutputBytes {
		return fmt.Errorf("JSON output exceeds %d bytes", maxJSONOutputBytes)
	}
	_, err = stdout.Write(append(canon, '\n'))
	return err
}

func readBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	lr := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("input exceeds maximum allowed size of %d bytes", maxBytes)
	}
	return data, nil
}

func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBounded(f, maxBytes)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oath-tmp-*")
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

func computeViewDigest(v oath.AuthoritativeView) string {
	d, err := policy.ComputeAuthoritativeViewDigest(v)
	if err != nil {
		return ""
	}
	return d
}

// isAllowedPackageArg enforces module-relative package arguments for `oath attest`
// (P0-10): allows ".", "./...", "./<clean-subpath>", or "./<clean-subpath>/...".
// Rejects leading '-', stdlib/external package names (e.g. "errors", "fmt"),
// absolute paths, parent traversal (".."), backslashes, NUL bytes, and empty/dot segments.
func isAllowedPackageArg(pkg string) error {
	if pkg == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			"package argument must not be empty", false, nil)
	}
	if strings.HasPrefix(pkg, "-") {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("package argument %q must not start with '-'", pkg), false, nil)
	}
	if strings.ContainsAny(pkg, "\\\x00\t\n\r ") {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("package argument %q contains disallowed characters", pkg), false, nil)
	}
	if pkg == "." || pkg == "./..." {
		return nil
	}
	if !strings.HasPrefix(pkg, "./") {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("package argument %q must be module-relative ('.', './...', or './<subpath>')", pkg), false, nil)
	}
	sub := strings.TrimPrefix(pkg, "./")
	sub = strings.TrimSuffix(sub, "/...")
	if sub == "" || sub == "." || strings.HasPrefix(sub, "/") || strings.HasSuffix(sub, "/") {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("package argument %q is not a clean module-relative path", pkg), false, nil)
	}
	for _, seg := range strings.Split(sub, "/") {
		if seg == "" || seg == "." || seg == ".." || seg == "..." {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				fmt.Sprintf("package argument %q contains disallowed path segment %q", pkg, seg), false, nil)
		}
	}
	if path.Clean(sub) != sub {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			fmt.Sprintf("package argument %q is not in canonical clean form", pkg), false, nil)
	}
	return nil
}

// signAdmissionReceiptEnvelope wraps rec in an in-toto v1 statement and signs a DSSE
// envelope under oath.SSHSIGNamespaceAdmission (P0-11).
func signAdmissionReceiptEnvelope(rec *oath.AdmissionReceipt, keyID string, priv ed25519.PrivateKey) (*oath.DSSEEnvelope, error) {
	if rec == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt must not be nil", false, nil)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "marshal admission receipt", false, err)
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon)
	digest := hex.EncodeToString(sum[:])
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{{
			Name:   rec.ProjectID + ":" + rec.TargetRef,
			Digest: map[string]string{"sha256": digest},
		}},
		PredicateType: oath.PredicateTypeAdmission,
		Predicate:     canon,
	}
	return receipt.SignStatement(stmt, oath.SSHSIGNamespaceAdmission, keyID, priv)
}

// verifyAdmissionReceiptEnvelope verifies a DSSE-signed AdmissionReceipt envelope
// against trusted allowedSigners using oath.SSHSIGNamespaceAdmission and the strict
// publisher/gate role allowlist (P0-11).
func verifyAdmissionReceiptEnvelope(env *oath.DSSEEnvelope, allowedSigners []oath.SignerIdentity) (*oath.AdmissionReceipt, *oath.SignerIdentity, error) {
	if env == nil {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "admission receipt DSSE envelope is required", false, nil)
	}
	if len(allowedSigners) == 0 {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonBaselineUnavailable, "no trusted allowed_signers available on protected base B", false, nil)
	}
	stmt, signer, err := receipt.VerifyEnvelope(env, oath.SSHSIGNamespaceAdmission, allowedSigners, allowedAdmissionRoles)
	if err != nil {
		return nil, nil, err
	}
	if stmt.PredicateType != oath.PredicateTypeAdmission {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("admission envelope has unexpected predicateType %q (want %q)", stmt.PredicateType, oath.PredicateTypeAdmission), false, nil)
	}
	predSum := sha256.Sum256(stmt.Predicate)
	if !statementHasSubjectSHA256(stmt, hex.EncodeToString(predSum[:])) {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"admission envelope subject sha256 does not bind receipt predicate digest", false, nil)
	}
	rec, err := receipt.ValidateAdmissionReceipt(stmt.Predicate)
	if err != nil {
		return nil, nil, err
	}
	return rec, signer, nil
}

// formatAllowedSignersLines formats SignerIdentity entries back to canonical OpenSSH
// allowed_signers lines (<principal> [<opt1,opt2,...>] <pubkey>\n), preserving
// role, revoked, namespaces, valid-after, and valid-before options cleanly (NEW-P0-01).
func formatAllowedSignersLines(signers []oath.SignerIdentity) []byte {
	var buf bytes.Buffer
	for _, s := range signers {
		principal := strings.TrimSpace(s.Principal)
		pubKey := strings.TrimSpace(s.PublicKey)
		if principal == "" || pubKey == "" {
			continue
		}
		var opts []string
		if role := strings.TrimSpace(s.Role); role != "" {
			opts = append(opts, "role="+role)
		}
		if s.Revoked {
			opts = append(opts, "revoked")
		}
		if len(s.Namespaces) > 0 {
			opts = append(opts, fmt.Sprintf(`namespaces="%s"`, strings.Join(s.Namespaces, ",")))
		}
		if s.ValidAfter != nil {
			opts = append(opts, fmt.Sprintf(`valid-after="%s"`, s.ValidAfter.UTC().Format(time.RFC3339)))
		}
		if s.ValidBefore != nil {
			opts = append(opts, fmt.Sprintf(`valid-before="%s"`, s.ValidBefore.UTC().Format(time.RFC3339)))
		}
		buf.WriteString(principal)
		if len(opts) > 0 {
			buf.WriteByte(' ')
			buf.WriteString(strings.Join(opts, ","))
		}
		buf.WriteByte(' ')
		buf.WriteString(pubKey)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// computeSpecDigest computes a deterministic SHA-256 over all spec_root entries
// present in manifest, sorted canonically. Equal manifests produce identical digests
// so routine code-only commits preserve parentSpecDigest == candidateSpecDigest.
func computeSpecDigest(polEngine oath.PolicyEngine, pol *oath.Policy, manifest *oath.SourceManifest) string {
	type specEntry struct {
		pathBase64 string
		gitMode    string
		objectType string
		sha256Hex  string
	}
	var entries []specEntry
	if manifest != nil {
		for _, ent := range manifest.Entries {
			rawPath, err := base64.StdEncoding.DecodeString(ent.PathBase64)
			if err != nil {
				continue
			}
			if polEngine.ClassifyZone(pol, string(rawPath)) == oath.ZoneSpecRoot {
				entries = append(entries, specEntry{
					pathBase64: ent.PathBase64,
					gitMode:    ent.GitMode,
					objectType: ent.ObjectType,
					sha256Hex:  ent.SHA256,
				})
			}
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].pathBase64 < entries[j].pathBase64
	})
	h := sha256.New()
	h.Write([]byte("oath.spec-digest/v1\n"))
	for _, e := range entries {
		fmt.Fprintf(h, "%s\t%s\t%s\t%s\n", e.pathBase64, e.gitMode, e.objectType, e.sha256Hex)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func isPathInsideDir(path, dir string) bool {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return true // fail closed
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return true // fail closed
	}
	if checkLexicalInside(absPath, absDir) {
		return true
	}
	// P0-R3: Also resolve symlinks via EvalSymlinks (walking up to longest existing ancestor)
	// so external symlinks pointing into the candidate repository cannot bypass the guard.
	resDir, err := resolvePathThroughSymlinks(absDir)
	if err != nil {
		return true // fail closed
	}
	resPath, err := resolvePathThroughSymlinks(absPath)
	if err != nil {
		return true // fail closed
	}
	return checkLexicalInside(resPath, resDir)
}

func checkLexicalInside(absPath, absDir string) bool {
	rel, err := filepath.Rel(absDir, absPath)
	if err != nil {
		return true // fail closed
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

func resolvePathThroughSymlinks(absPath string) (string, error) {
	if resolved, err := filepath.EvalSymlinks(absPath); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	// Walk up to the longest existing ancestor and re-join remaining segments.
	var suffix []string
	cur := absPath
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return absPath, nil
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, suffix...)
			return filepath.Join(parts...), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
}

// isPolicyWeaker reports whether override weakens any mandatory control or floor
// relative to base (docs/SPEC.md §1, R01, R07).
func isPolicyWeaker(polEngine oath.PolicyEngine, base, override *oath.Policy) bool {
	if base == nil || override == nil {
		return false
	}
	if override.StrictMode != base.StrictMode && !override.StrictMode {
		return true
	}
	if override.RequirePersonalSig != base.RequirePersonalSig && !override.RequirePersonalSig {
		return true
	}
	if override.RequiredReviewQuorum < base.RequiredReviewQuorum {
		return true
	}
	if override.TrustEpoch < base.TrustEpoch {
		return true
	}
	if !base.AllowSubmodules && override.AllowSubmodules {
		return true
	}
	if !base.AllowLFS && override.AllowLFS {
		return true
	}
	if !base.AllowSoloMaintainer && override.AllowSoloMaintainer {
		return true
	}
	if !base.AllowMultiAssignment && override.AllowMultiAssignment {
		return true
	}
	if !base.AllowCrossJobImport && override.AllowCrossJobImport {
		return true
	}
	if !base.AllowSelectiveReuse && override.AllowSelectiveReuse {
		return true
	}
	if base.Salt != "" && override.Salt != base.Salt {
		return true
	}
	if len(base.RequiredProfiles) > 0 && !isSubset(base.RequiredProfiles, override.RequiredProfiles) {
		return true
	}
	if len(base.RequiredVerifiers) > 0 && !isSubset(base.RequiredVerifiers, override.RequiredVerifiers) {
		return true
	}
	if findings := polEngine.CheckAssuranceDowngrade(base.HardFloors, override.HardFloors, base.HardFloors); len(findings) > 0 {
		return true
	}
	if findings := polEngine.CheckAssuranceDowngrade(base.DefaultNewCaseFloor, override.DefaultNewCaseFloor, base.HardFloors); len(findings) > 0 {
		return true
	}
	return false
}

func isSubset(need, have []string) bool {
	haveSet := make(map[string]bool, len(have))
	for _, h := range have {
		haveSet[h] = true
	}
	for _, n := range need {
		if !haveSet[n] {
			return false
		}
	}
	return true
}

// loadProtectedPolicy enforces R01: policy is loaded strictly from protected view B.
// Caller-supplied --policy is accepted only for bootstrap/B1 observation when absent on B
// (and never from inside the candidate repository working tree); if B already has a
// policy, any weaker override (or any different digest in B2) is rejected.
func loadProtectedPolicy(
	ctx context.Context,
	gp *gitplumb.Client,
	polEngine oath.PolicyEngine,
	baseOID string,
	explicitPath string,
	mode oath.DeploymentMode,
) (*oath.Policy, string, error) {
	baseRaw, baseErr := gp.ReadBlobAt(ctx, baseOID, policyRelPath)
	baseExists := baseErr == nil
	if baseErr != nil && !errors.Is(baseErr, os.ErrNotExist) {
		return nil, "", baseErr
	}

	var basePol *oath.Policy
	if baseExists {
		var err error
		basePol, err = polEngine.ParsePolicy(baseRaw)
		if err != nil {
			return nil, "", err
		}
	}

	if explicitPath != "" {
		expRaw, err := readFileBounded(explicitPath, maxInputFileBytes)
		if err != nil {
			return nil, "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("read --policy %q", explicitPath), false, err)
		}
		expPol, err := polEngine.ParsePolicy(expRaw)
		if err != nil {
			return nil, "", err
		}
		if baseExists {
			if isPolicyWeaker(polEngine, basePol, expPol) {
				return nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAssuranceDowngrade,
					"caller-supplied policy weakens protected baseline policy on B", false, nil)
			}
			if mode == oath.ModeEnforced && expPol.Digest != basePol.Digest {
				return nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
					"caller-supplied policy differs from protected baseline policy on B in B2 mode", false, nil)
			}
			return basePol, "base", nil
		}
		// Policy absent on B: reject candidate-tree policy attempting to authorize itself (R01).
		if isPathInsideDir(explicitPath, gp.RepoRoot()) {
			return nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				"candidate-tree policy cannot authorize itself when .oath/policy.json is absent on B", false, nil)
		}
		if mode == oath.ModeEnforced {
			return nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonBaselineUnavailable,
				"B2 enforcement requires .oath/policy.json committed on protected base B", false, nil)
		}
		return expPol, "bootstrap", nil
	}

	if baseExists {
		return basePol, "base", nil
	}
	return nil, "", oath.NewGateError(oath.StatusInconclusive, oath.ReasonBaselineUnavailable,
		".oath/policy.json not found on protected base B", false, nil)
}

// loadAllowedSigners enforces P0-01:
//   - Always reads .oath/allowed_signers AND .oath/revocations from protected base B
//     (marking all keys parsed from .oath/revocations as Revoked=true).
//   - In ModeEnforced (B2), any --allowed-signers override is REJECTED.
//   - In ModeObserve (B1) bootstrap (only when absent on B), any path inside
//     gp.RepoRoot() is REJECTED so candidate working trees cannot supply trust roots.
func loadAllowedSigners(
	ctx context.Context,
	gp *gitplumb.Client,
	baseOID string,
	explicitPath string,
	mode oath.DeploymentMode,
) ([]oath.SignerIdentity, error) {
	if explicitPath != "" && mode == oath.ModeEnforced {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
			"--allowed-signers override is forbidden in mode B2; commit trust roots on protected base B", false, nil)
	}

	var baseSigners []oath.SignerIdentity
	var revocations []oath.SignerIdentity
	baseExists := false

	if gp != nil && baseOID != "" {
		raw, err := gp.ReadBlobAt(ctx, baseOID, signersRelPath)
		if err == nil {
			baseExists = true
			baseSigners, err = receipt.ParseAllowedSigners(raw)
			if err != nil {
				return nil, err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}

		revRaw, revErr := gp.ReadBlobAt(ctx, baseOID, revocationsRelPath)
		if revErr == nil {
			parsedRev, parseErr := receipt.ParseAllowedSigners(revRaw)
			if parseErr != nil {
				return nil, parseErr
			}
			for i := range parsedRev {
				parsedRev[i].Revoked = true
			}
			revocations = append(revocations, parsedRev...)
		} else if !errors.Is(revErr, os.ErrNotExist) {
			return nil, revErr
		}
	}

	if explicitPath != "" {
		if baseExists {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				"--allowed-signers cannot override existing .oath/allowed_signers on protected base B", false, nil)
		}
		if gp != nil && isPathInsideDir(explicitPath, gp.RepoRoot()) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				"candidate-tree allowed_signers cannot supply trust root", false, nil)
		}
		raw, err := readFileBounded(explicitPath, maxInputFileBytes)
		if err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema,
				fmt.Sprintf("read --allowed-signers %q", explicitPath), false, err)
		}
		parsed, err := receipt.ParseAllowedSigners(raw)
		if err != nil {
			return nil, err
		}
		return append(parsed, revocations...), nil
	}

	if !baseExists && len(revocations) == 0 {
		return nil, nil
	}
	return append(baseSigners, revocations...), nil
}

// loadOracles loads qualified OracleControl entries from protected base B
// (.oath/oracles.json) or an explicit --oracles path (P0-15).
func loadOracles(
	ctx context.Context,
	gp *gitplumb.Client,
	receiptSvc *receipt.Service,
	baseOID string,
	explicitPath string,
	mode oath.DeploymentMode,
) ([]oath.OracleControl, error) {
	var baseRaw []byte
	baseExists := false
	if gp != nil && baseOID != "" {
		raw, err := gp.ReadBlobAt(ctx, baseOID, oraclesRelPath)
		if err == nil {
			baseExists = true
			baseRaw = raw
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	if explicitPath != "" {
		// P0-R3: In ModeEnforced (B2), disallow unsigned --oracles overrides completely
		// (matching --allowed-signers and --policy: oracle controls must come from protected B).
		if mode == oath.ModeEnforced {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				"--oracles override is forbidden in mode B2; commit .oath/oracles.json on protected base B", false, nil)
		}
		if baseExists {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				"--oracles cannot override existing .oath/oracles.json on protected base B", false, nil)
		}
		if gp != nil && isPathInsideDir(explicitPath, gp.RepoRoot()) {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation,
				"candidate-tree oracles file cannot authorize itself", false, nil)
		}
		raw, err := readFileBounded(explicitPath, maxInputFileBytes)
		if err != nil {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonOracleNotQualified,
				fmt.Sprintf("read --oracles %q", explicitPath), false, err)
		}
		var controls []oath.OracleControl
		if err := receiptSvc.DecodeStrictJSON(raw, &controls); err != nil {
			return nil, err
		}
		return controls, nil
	}

	if !baseExists {
		return nil, nil
	}
	var controls []oath.OracleControl
	if err := receiptSvc.DecodeStrictJSON(baseRaw, &controls); err != nil {
		return nil, err
	}
	return controls, nil
}

func configuredRequiredSigners(allowed []oath.SignerIdentity) []string {
	seen := make(map[string]bool)
	for _, s := range allowed {
		if !s.Revoked && strings.TrimSpace(s.Principal) != "" {
			seen[s.Principal] = true
		}
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func statementHasSubjectSHA256(stmt *oath.InTotoStatement, wantHex string) bool {
	if stmt == nil || wantHex == "" {
		return false
	}
	for _, s := range stmt.Subject {
		if s.Digest["sha256"] == wantHex {
			return true
		}
	}
	return false
}

func loadDSSEEnvelopeFile(path string) (*oath.DSSEEnvelope, error) {
	raw, err := readFileBounded(path, maxInputFileBytes)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("read DSSE envelope %q", path), false, err)
	}
	var env oath.DSSEEnvelope
	if err := receipt.DecodeStrictJSON(raw, &env); err != nil {
		return nil, err
	}
	return &env, nil
}

// loadEd25519PrivateKey reads an ed25519 private key strictly from a regular file path
// with owner-only permissions (mode & 0o077 == 0). Raw hex keys on CLI argv are rejected
// to prevent leaking private keys via /proc/<pid>/cmdline (P2-01).
// Supports PKCS#8 PEM, 32-byte seed hex (64 chars), and 64-byte full key hex (128 chars).
func loadEd25519PrivateKey(spec string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, errors.New("private key file path is empty")
	}
	info, err := os.Lstat(trimmed)
	if err != nil {
		return nil, fmt.Errorf("private key must be an existing file path (raw argv keys are rejected): %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("private key file %q must not be a symlink", trimmed)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("private key path %q must be a regular file", trimmed)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("private key file %q permissions %04o are too permissive (must have no group/other bits, e.g. 0600 or 0400)", trimmed, perm)
	}
	raw, err := readFileBounded(trimmed, 64*1024)
	if err != nil {
		return nil, fmt.Errorf("read private key %q: %w", trimmed, err)
	}
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(text, "-----BEGIN ") {
		block, rest := pem.Decode([]byte(text))
		if block == nil || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("invalid PEM private key")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse PKCS#8 private key: %w", err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("expected ed25519 private key in PKCS#8 PEM, got %T", parsed)
		}
		return priv, nil
	}
	decoded, err := hex.DecodeString(text)
	if err != nil {
		return nil, fmt.Errorf("private key must be PKCS#8 PEM or hex-encoded ed25519 key: %w", err)
	}
	switch len(decoded) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(decoded), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(decoded), nil
	default:
		return nil, fmt.Errorf("unexpected hex ed25519 key length %d (want 32 or 64 bytes)", len(decoded))
	}
}

func gateErrDetails(err error, fallbackStatus oath.GateStatus, fallbackReason string) (oath.GateStatus, string, bool) {
	var ge *oath.GateError
	if errors.As(err, &ge) {
		return ge.Status, oath.SafeReasonCode(ge.ReasonCode), ge.Retryable
	}
	return fallbackStatus, oath.SafeReasonCode(fallbackReason), false
}

func listJSONFilesSorted(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		if strings.HasSuffix(ent.Name(), ".json") {
			files = append(files, filepath.Join(dir, ent.Name()))
		}
	}
	sort.Strings(files)
	return files, nil
}
