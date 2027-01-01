package receipt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"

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
// validates the in-toto v1 header/subject/predicateType, and signs the DSSE PAE
// using OpenSSH SSHSIG with namespace.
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
	if err := validateInTotoStatement(stmt); err != nil {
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

// VerifyEnvelope validates a DSSE envelope wrapping an in-toto Statement v1:
//   - enforces payloadType == application/vnd.in-toto+json (R46)
//   - rejects duplicate JSON keys BEFORE decoding (R46)
//   - enforces _type, non-empty subject with 64-hex sha256 digest, and allowed predicateType
//   - verifies SSHSIG signature over DSSE PAE against a non-revoked signer in allowed
//   - enforces requiredRoles when non-empty (e.g. verifier key cannot satisfy maintainer role)
func VerifyEnvelope(env *oath.DSSEEnvelope, namespace string, allowed []oath.SignerIdentity, requiredRoles []string) (*oath.InTotoStatement, *oath.SignerIdentity, error) {
	if env == nil {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE envelope must not be nil", false, nil)
	}
	if namespace == "" {
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE namespace must not be empty", false, nil)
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
	if err := validateInTotoStatement(&stmt); err != nil {
		return nil, nil, err
	}

	pae := DSSEPAE(env.PayloadType, payload)

	var sawRevokedMatch bool
	var sawRoleMismatch bool

	for _, sig := range env.Signatures {
		sigPEM, err := base64.StdEncoding.Strict().DecodeString(sig.Sig)
		if err != nil {
			continue
		}
		for _, signer := range allowed {
			pub, derivedKeyID, err := ParseOpenSSHPublicKey(signer.PublicKey)
			if err != nil {
				continue
			}
			if sig.KeyID != "" && sig.KeyID != signer.KeyID && sig.KeyID != derivedKeyID {
				continue
			}
			if err := VerifySSHSIG(sigPEM, pub, namespace, pae); err != nil {
				continue
			}
			// Signature is cryptographically valid for this signer. Enforce revocation and roles.
			if signer.Revoked {
				sawRevokedMatch = true
				continue
			}
			if len(requiredRoles) > 0 && !slices.Contains(requiredRoles, signer.Role) {
				sawRoleMismatch = true
				continue
			}
			matched := signer
			if matched.KeyID == "" {
				matched.KeyID = derivedKeyID
			}
			return &stmt, &matched, nil
		}
	}

	switch {
	case sawRoleMismatch:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("DSSE signer role does not satisfy required roles %v", requiredRoles), false, nil)
	case sawRevokedMatch:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "DSSE signature matches only a revoked signer", false, nil)
	default:
		return nil, nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "no valid DSSE signature matched an authorized signer", false, nil)
	}
}

func validateInTotoStatement(stmt *oath.InTotoStatement) error {
	if stmt.Type != oath.InTotoStatementTypeV1 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid in-toto _type %q, want %q", stmt.Type, oath.InTotoStatementTypeV1), false, nil)
	}
	if !AllowedPredicateTypes[stmt.PredicateType] {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported or legacy predicateType %q", stmt.PredicateType), false, nil)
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
