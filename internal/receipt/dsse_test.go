package receipt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func testSubjectDigest() string {
	return strings.Repeat("a", 64)
}

func testStatement(predType string, pred json.RawMessage) *oath.InTotoStatement {
	return &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{
				Name:   "manifest.json",
				Digest: map[string]string{"sha256": testSubjectDigest()},
			},
		},
		PredicateType: predType,
		Predicate:     pred,
	}
}

func TestDSSESignAndVerifyEnvelope(t *testing.T) {
	_, privVerifier, pubLineVerifier, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, privMaint, pubLineMaint, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, privRevoked, pubLineRevoked, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	allowedRaw := strings.Join([]string{
		"verifier@ci,role=verifier " + pubLineVerifier,
		"alice@example.com,role=maintainer " + pubLineMaint,
		"old@example.com,role=maintainer revoked " + pubLineRevoked,
	}, "\n")
	allowed, err := ParseAllowedSigners([]byte(allowedRaw))
	if err != nil {
		t.Fatal(err)
	}

	svc := NewService()
	stmt := testStatement(oath.PredicateTypeVerifierOutcome, json.RawMessage(`{"b":2,"a":1}`))
	env, err := svc.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, "", privVerifier)
	if err != nil {
		t.Fatalf("SignStatement: %v", err)
	}

	gotStmt, gotSigner, err := svc.VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, allowed, []string{"verifier"})
	if err != nil {
		t.Fatalf("VerifyEnvelope valid verifier: %v", err)
	}
	if gotStmt.PredicateType != oath.PredicateTypeVerifierOutcome {
		t.Fatalf("unexpected predicateType: %s", gotStmt.PredicateType)
	}
	if gotSigner.Principal != "verifier@ci" || gotSigner.Role != "verifier" {
		t.Fatalf("unexpected signer: %+v", gotSigner)
	}

	// Service verifier key CANNOT satisfy maintainer role!
	_, _, err = svc.VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, allowed, []string{"maintainer"})
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Wrong payloadType must be rejected (R46).
	badTypeEnv := *env
	badTypeEnv.PayloadType = "application/json"
	_, _, err = svc.VerifyEnvelope(&badTypeEnv, oath.SSHSIGNamespaceVerifier, allowed, []string{"verifier"})
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Wrong namespace must be rejected.
	_, _, err = svc.VerifyEnvelope(env, oath.SSHSIGNamespaceAdmission, allowed, []string{"verifier"})
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Revoked signer must be rejected even with valid signature.
	revokedEnv, err := svc.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, "", privRevoked)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = svc.VerifyEnvelope(revokedEnv, oath.SSHSIGNamespaceVerifier, allowed, []string{"maintainer"})
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Duplicate JSON key inside signed payload must be rejected BEFORE decoding (R46).
	dupPayload := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"m","digest":{"sha256":"` + testSubjectDigest() + `"}}],"predicateType":"https://oath.dev/verifier/v1.2","predicate":{"x":1,"x":2}}`)
	dupPAE := DSSEPAE(oath.DSSEPayloadTypeInToto, dupPayload)
	dupSig, err := SignSSHSIG(privVerifier, oath.SSHSIGNamespaceVerifier, dupPAE)
	if err != nil {
		t.Fatal(err)
	}
	dupEnv := &oath.DSSEEnvelope{
		PayloadType: oath.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(dupPayload),
		Signatures:  []oath.DSSESignature{{Sig: base64.StdEncoding.EncodeToString(dupSig)}},
	}
	_, _, err = svc.VerifyEnvelope(dupEnv, oath.SSHSIGNamespaceVerifier, allowed, []string{"verifier"})
	assertReasonCode(t, err, oath.ReasonDuplicateJSONKey)

	// Unknown/legacy v1.1 predicateType must be rejected.
	legacyPayload := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"m","digest":{"sha256":"` + testSubjectDigest() + `"}}],"predicateType":"https://oath.dev/verifier/v1.1","predicate":{}}`)
	legacyPAE := DSSEPAE(oath.DSSEPayloadTypeInToto, legacyPayload)
	legacySig, err := SignSSHSIG(privVerifier, oath.SSHSIGNamespaceVerifier, legacyPAE)
	if err != nil {
		t.Fatal(err)
	}
	legacyEnv := &oath.DSSEEnvelope{
		PayloadType: oath.DSSEPayloadTypeInToto,
		Payload:     base64.StdEncoding.EncodeToString(legacyPayload),
		Signatures:  []oath.DSSESignature{{Sig: base64.StdEncoding.EncodeToString(legacySig)}},
	}
	_, _, err = svc.VerifyEnvelope(legacyEnv, oath.SSHSIGNamespaceVerifier, allowed, []string{"verifier"})
	assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

	// Maintainer key succeeds when maintainer role is required.
	maintStmt := testStatement(oath.PredicateTypeWaiver, json.RawMessage(`{"waiver_id":"w1"}`))
	maintEnv, err := svc.SignStatement(maintStmt, oath.SSHSIGNamespaceWaiver, "", privMaint)
	if err != nil {
		t.Fatal(err)
	}
	_, gotMaint, err := svc.VerifyEnvelope(maintEnv, oath.SSHSIGNamespaceWaiver, allowed, []string{"maintainer"})
	if err != nil {
		t.Fatalf("VerifyEnvelope valid maintainer: %v", err)
	}
	if gotMaint.Role != "maintainer" {
		t.Fatalf("got role %q, want maintainer", gotMaint.Role)
	}

	// SignStatement rejects non-ed25519 keys.
	if _, err := svc.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, "", "not-a-key"); err == nil {
		t.Fatal("expected error for invalid key type")
	}
	if _, err := svc.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, "", ed25519.PrivateKey{}); err == nil {
		t.Fatal("expected error for empty private key")
	}
	// SignStatement rejects invalid subject digest.
	badSubj := testStatement(oath.PredicateTypeVerifierOutcome, json.RawMessage(`{}`))
	badSubj.Subject[0].Digest["sha256"] = "not-hex"
	if _, err := svc.SignStatement(badSubj, oath.SSHSIGNamespaceVerifier, "", privVerifier); err == nil {
		t.Fatal("expected error for invalid subject digest")
	}
}
