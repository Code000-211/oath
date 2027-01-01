package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

// AllowedPredicateTypes defines the strict set of accepted in-toto v1 predicate types.
// Unknown and legacy v1/v1.1 predicate formats are rejected (R46).
var AllowedPredicateTypes = map[string]bool{
	oath.PredicateTypeVerifierOutcome: true,
	oath.PredicateTypeGateEvaluation:  true,
	oath.PredicateTypeAdmission:       true,
	oath.PredicateTypeWaiver:          true,
	oath.PredicateTypeSpecChange:      true,
	oath.PredicateTypeProvenance:      true,
}

// PredicateTypeNamespaces binds each allowed predicateType to its required SSHSIG namespace (P1-18).
var PredicateTypeNamespaces = map[string]string{
	oath.PredicateTypeVerifierOutcome: oath.SSHSIGNamespaceVerifier,
	oath.PredicateTypeGateEvaluation:  oath.SSHSIGNamespaceAdmission,
	oath.PredicateTypeAdmission:       oath.SSHSIGNamespaceAdmission,
	oath.PredicateTypeWaiver:          oath.SSHSIGNamespaceWaiver,
	oath.PredicateTypeSpecChange:      oath.SSHSIGNamespaceSpec,
	oath.PredicateTypeProvenance:      oath.SSHSIGNamespaceProvenance,
}

// DSSEPAE computes the DSSE v1 Pre-Authentication Encoding:
// "DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload
func DSSEPAE(payloadType string, payload []byte) []byte {
	header := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, len(header)+len(payload))
	copy(out, header)
	copy(out[len(header):], payload)
	return out
}

// SignStatement canonicalizes stmt per RFC 8785 (rejecting duplicate keys),
// validates the in-toto v1 header/subject/predicateType/namespace binding,
// and signs the DSSE PAE using OpenSSH SSHSIG with namespace.
func SignStatement(stmt *oath.InTotoStatement, namespace string, keyID string, privKey any) (*oath.DSSEEnvelope, error) {
	if stmt == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "statement must not be nil", false, nil)
	}
	if namespace == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE namespace must not be empty", false, nil)
	}
	priv, ok := privKey.(ed25519.PrivateKey)
	if !ok {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "signing key must be ed25519.PrivateKey", false, nil)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid ed25519 private key size", false, nil)
	}
	if err := validateInTotoStatement(stmt, namespace); err != nil {
		return nil, err
	}

	raw, err := json.Marshal(stmt)
	if err != nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "marshal in-toto statement failed", false, err)
	}
	canon, err := CanonicalizeJSON(raw)
	if err != nil {
		return nil, err
	}

	if keyID == "" {
		pub := priv.Public().(ed25519.PublicKey)
		keyID = sshPublicKeyID(encodeSSHPublicKeyBlob(pub))
	}

	pae := DSSEPAE(oath.DSSEPayloadTypeInToto, canon)
	sigPEM, err := SignSSHSIG(priv, namespace, pae)
	if err != nil {
		return nil, err
	}

	return &oath.DSSEEnvelope{
		PayloadType: oath.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(canon),
		Signatures: []oath.DSSESignature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sigPEM),
			},
		},
	}, nil
}

// AddStatementSignature appends an additional Ed25519 SSHSIG signature over an
// existing DSSE envelope's payload (used for multi-signer cryptographic quorums).
func AddStatementSignature(env *oath.DSSEEnvelope, namespace string, keyID string, priv ed25519.PrivateKey) error {
	if env == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE envelope must not be nil", false, nil)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid ed25519 private key size", false, nil)
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid base64 in DSSE payload", false, err)
	}
	if keyID == "" {
		pub := priv.Public().(ed25519.PublicKey)
		keyID = sshPublicKeyID(encodeSSHPublicKeyBlob(pub))
	}
	pae := DSSEPAE(env.PayloadType, payload)
	sigPEM, err := SignSSHSIG(priv, namespace, pae)
	if err != nil {
		return err
	}
	env.Signatures = append(env.Signatures, oath.DSSESignature{
		KeyID: keyID,
		Sig:   base64.StdEncoding.EncodeToString(sigPEM),
	})
	return nil
}

// VerifyEnvelope validates a DSSE envelope wrapping an in-toto Statement v1 and
// requires at least 1 valid non-revoked signer satisfying requiredRoles (which must be non-empty).
func VerifyEnvelope(env *oath.DSSEEnvelope, namespace string, allowed []oath.SignerIdentity, requiredRoles []string) (*oath.InTotoStatement, *oath.SignerIdentity, error) {
	stmt, signers, err := VerifyEnvelopeQuorum(env, namespace, allowed, requiredRoles, 1, time.Now().UTC())
	if err != nil {
		return nil, nil, err
	}
	matched := signers[0]
	return stmt, &matched, nil
}

// VerifyEnvelopeQuorum validates a DSSE envelope wrapping an in-toto Statement v1:
//   - enforces payloadType == application/vnd.in-toto+json (R46)
//   - rejects duplicate / case-variant JSON keys BEFORE decoding (P0-02, R46)
//   - enforces _type, non-empty subject with 64-hex sha256 digest, allowed predicateType,
//     non-empty JSON object predicate, and predicateType->namespace binding (P1-18)
//   - enforces global key revocation across ALL entries in allowed (P0-07)
//   - enforces per-signer namespace restrictions and valid-after/valid-before windows (P0-07)
//   - enforces non-empty requiredRoles (P1-18) and collects >= minQuorum distinct authorized principals (P0-12)
func VerifyEnvelopeQuorum(env *oath.DSSEEnvelope, namespace string, allowed []oath.SignerIdentity, requiredRoles []string, minQuorum int, now time.Time) (*oath.InTotoStatement, []oath.SignerIdentity, error) {
	if env == nil {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE envelope must not be nil", false, nil)
	}
	if namespace == "" {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE namespace must not be empty", false, nil)
	}
	if len(requiredRoles) == 0 {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "requiredRoles must not be empty", false, nil)
	}
	if minQuorum < 1 {
		minQuorum = 1
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if env.PayloadType != oath.DSSEPayloadTypeInToto {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid DSSE payloadType %q, want %q", env.PayloadType, oath.DSSEPayloadTypeInToto), false, nil)
	}
	if len(env.Signatures) == 0 {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE envelope contains no signatures", false, nil)
	}

	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid base64 in DSSE payload", false, err)
	}

	// Explicitly reject duplicate JSON keys BEFORE map/struct decoding (R46).
	if err := RejectDuplicateKeys(payload); err != nil {
		return nil, nil, err
	}

	var stmt oath.InTotoStatement
	if err := DecodeStrictJSON(payload, &stmt); err != nil {
		return nil, nil, err
	}
	if err := validateInTotoStatement(&stmt, namespace); err != nil {
		return nil, nil, err
	}

	// Global key revocation pass (P0-07): a key revoked anywhere in allowed/revocations
	// can NEVER verify even if an earlier active line also lists that key.
	revokedKeys := make(map[string]bool)
	type parsedSigner struct {
		id           oath.SignerIdentity
		pub          ed25519.PublicKey
		derivedKeyID string
	}
	parsedAllowed := make([]parsedSigner, 0, len(allowed))
	for _, signer := range allowed {
		pub, derivedKeyID, err := ParseOpenSSHPublicKey(signer.PublicKey)
		if err != nil {
			continue
		}
		if signer.Revoked {
			revokedKeys[derivedKeyID] = true
			continue
		}
		parsedAllowed = append(parsedAllowed, parsedSigner{
			id:           signer,
			pub:          pub,
			derivedKeyID: derivedKeyID,
		})
	}

	pae := DSSEPAE(env.PayloadType, payload)

	var sawRevokedMatch bool
	var sawRoleMismatch bool
	var sawNamespaceMismatch bool
	var sawExpiredSigner bool

	verifiedByPrincipal := make(map[string]oath.SignerIdentity)
	verifiedByKeyID := make(map[string]bool)
	var verifiedSigners []oath.SignerIdentity

	for _, sig := range env.Signatures {
		sigPEM, err := base64.StdEncoding.Strict().DecodeString(sig.Sig)
		if err != nil {
			continue
		}
		// Check whether this signature belongs to a globally revoked key first.
		revokedHit := false
		for _, signer := range allowed {
			if !signer.Revoked {
				continue
			}
			pub, derivedKeyID, err := ParseOpenSSHPublicKey(signer.PublicKey)
			if err != nil {
				continue
			}
			if sig.KeyID != "" && sig.KeyID != signer.KeyID && sig.KeyID != derivedKeyID {
				continue
			}
			if VerifySSHSIG(sigPEM, pub, namespace, pae) == nil {
				sawRevokedMatch = true
				revokedHit = true
				break
			}
		}
		if revokedHit {
			continue
		}

		for _, ps := range parsedAllowed {
			if revokedKeys[ps.derivedKeyID] {
				if VerifySSHSIG(sigPEM, ps.pub, namespace, pae) == nil {
					sawRevokedMatch = true
				}
				continue
			}
			if sig.KeyID != "" && sig.KeyID != ps.id.KeyID && sig.KeyID != ps.derivedKeyID {
				continue
			}
			if err := VerifySSHSIG(sigPEM, ps.pub, namespace, pae); err != nil {
				continue
			}
			// Enforce per-signer allowed namespaces (P0-07).
			if len(ps.id.Namespaces) > 0 && !slices.Contains(ps.id.Namespaces, namespace) {
				sawNamespaceMismatch = true
				continue
			}
			// Enforce per-signer valid-after / valid-before windows (P0-07).
			if ps.id.ValidAfter != nil && now.Before(*ps.id.ValidAfter) {
				sawExpiredSigner = true
				continue
			}
			if ps.id.ValidBefore != nil && !now.Before(*ps.id.ValidBefore) {
				sawExpiredSigner = true
				continue
			}
			// Enforce role allowlist.
			if !slices.Contains(requiredRoles, ps.id.Role) {
				sawRoleMismatch = true
				continue
			}
			matched := ps.id
			if matched.KeyID == "" {
				matched.KeyID = ps.derivedKeyID
			}
			// P2-R1: Deduplicate quorum signers by BOTH Principal and derivedKeyID so one
			// key assigned to two principals can never satisfy quorum=2 alone.
			if _, exists := verifiedByPrincipal[matched.Principal]; !exists && !verifiedByKeyID[ps.derivedKeyID] {
				verifiedByPrincipal[matched.Principal] = matched
				verifiedByKeyID[ps.derivedKeyID] = true
				verifiedSigners = append(verifiedSigners, matched)
			}
			break
		}
	}

	if len(verifiedSigners) >= minQuorum {
		return &stmt, verifiedSigners, nil
	}

	switch {
	case sawRevokedMatch:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE signature matches a revoked signer", false, nil)
	case sawNamespaceMismatch:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("DSSE signer is not authorized for namespace %q", namespace), false, nil)
	case sawExpiredSigner:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE signer key is outside its allowed validity window", false, nil)
	case sawRoleMismatch:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("DSSE signer role does not satisfy required roles %v", requiredRoles), false, nil)
	case len(verifiedSigners) > 0 && len(verifiedSigners) < minQuorum:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid, fmt.Sprintf("DSSE cryptographic signer quorum %d below required %d", len(verifiedSigners), minQuorum), false, nil)
	default:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "no valid DSSE signature matched an authorized signer", false, nil)
	}
}

func validateInTotoStatement(stmt *oath.InTotoStatement, namespace string) error {
	if stmt.Type != oath.InTotoStatementTypeV1 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid in-toto _type %q, want %q", stmt.Type, oath.InTotoStatementTypeV1), false, nil)
	}
	if !AllowedPredicateTypes[stmt.PredicateType] {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported or legacy predicateType %q", stmt.PredicateType), false, nil)
	}
	if expectedNS, ok := PredicateTypeNamespaces[stmt.PredicateType]; ok && namespace != expectedNS {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("predicateType %q requires SSHSIG namespace %q, got %q", stmt.PredicateType, expectedNS, namespace), false, nil)
	}
	if len(stmt.Subject) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "in-toto statement subject must not be empty", false, nil)
	}
	for i, subj := range stmt.Subject {
		if subj.Name == "" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("in-toto subject[%d] name must not be empty", i), false, nil)
		}
		sha := subj.Digest["sha256"]
		if !isLowerHex64(sha) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("in-toto subject[%d] missing valid 64-hex sha256 digest", i), false, nil)
		}
	}
	trimmedPred := bytes.TrimSpace(stmt.Predicate)
	if len(trimmedPred) < 2 || trimmedPred[0] != '{' || trimmedPred[len(trimmedPred)-1] != '}' {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "in-toto statement predicate must be a non-empty JSON object", false, nil)
	}
	if err := RejectDuplicateKeys(trimmedPred); err != nil {
		return err
	}
	return nil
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
