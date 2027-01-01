package receipt

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

func TestNeonSecurityRegressionsReceipt(t *testing.T) {
	t.Run("P0-02_CaseInsensitiveDupAndCaseMismatchRejected", func(t *testing.T) {
		m := baseImplOutcomeMap()
		raw := mustMarshal(t, m)
		// Inject case-colliding duplicate keys ("DOMAIN_VERDICT":"pass" overwriting "domain_verdict":"fail").
		tampered := strings.Replace(string(raw), `"domain_verdict":"pass"`, `"domain_verdict":"fail","DOMAIN_VERDICT":"pass"`, 1)
		_, err := ValidateVerifierOutcome([]byte(tampered), "salt-v1", strings.Repeat("5", 64))
		assertReasonCode(t, err, oath.ReasonDuplicateJSONKey)

		// Single wrong-case key ("EXECUTION_ERROR":null instead of "execution_error":null) MUST be rejected.
		wrongCase := strings.Replace(string(raw), `"execution_error":null`, `"EXECUTION_ERROR":null`, 1)
		_, err = ValidateVerifierOutcome([]byte(wrongCase), "salt-v1", strings.Repeat("5", 64))
		assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)
	})

	t.Run("P0-07_AppendOnlyRevocationAndNamespacesAndValidity", func(t *testing.T) {
		_, priv, pubLine, err := GenerateEd25519Keypair()
		if err != nil {
			t.Fatal(err)
		}
		// Active on line 1, revoked on line 2!
		signersRaw := []byte(
			"alice@example.com,role=verifier " + pubLine + "\n" +
				"alice@example.com,role=verifier revoked " + pubLine + "\n",
		)
		allowed, err := ParseAllowedSigners(signersRaw)
		if err != nil {
			t.Fatalf("ParseAllowedSigners: %v", err)
		}
		stmt := &oath.InTotoStatement{
			Type:          oath.InTotoStatementTypeV1,
			Subject:       []oath.InTotoSubject{{Name: "manifest", Digest: map[string]string{"sha256": strings.Repeat("1", 64)}}},
			PredicateType: oath.PredicateTypeVerifierOutcome,
			Predicate:     json.RawMessage(`{"ok":true}`),
		}
		env, err := SignStatement(stmt, oath.SSHSIGNamespaceVerifier, "", priv)
		if err != nil {
			t.Fatalf("SignStatement: %v", err)
		}
		if _, _, err := VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, allowed, []string{"verifier"}); err == nil {
			t.Fatal("append-only revoked signer MUST be rejected")
		}

		// Namespace restriction enforced.
		nsSigners, err := ParseAllowedSigners([]byte(`alice@example.com,role=verifier namespaces="oath-waiver-v1" ` + pubLine + "\n"))
		if err != nil {
			t.Fatalf("ParseAllowedSigners namespaces: %v", err)
		}
		if _, _, err := VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, nsSigners, []string{"verifier"}); err == nil {
			t.Fatal("signer restricted to oath-waiver-v1 MUST NOT verify oath-verifier-v1")
		}

		// valid-before enforced.
		expiredSigners, err := ParseAllowedSigners([]byte(`alice@example.com,role=verifier valid-before="20200101Z" ` + pubLine + "\n"))
		if err != nil {
			t.Fatalf("ParseAllowedSigners valid-before: %v", err)
		}
		if _, _, err := VerifyEnvelope(env, oath.SSHSIGNamespaceVerifier, expiredSigners, []string{"verifier"}); err == nil {
			t.Fatal("expired valid-before signer MUST be rejected")
		}

		// Unknown option fails closed.
		if _, err := ParseAllowedSigners([]byte(`alice@example.com,role=verifier cert-authority ` + pubLine + "\n")); err == nil {
			t.Fatal("unsupported allowed_signers option MUST fail closed")
		}
	})

	t.Run("P1-18_PredicateNamespaceBindingAndNonEmptyRoles", func(t *testing.T) {
		_, priv, pubLine, err := GenerateEd25519Keypair()
		if err != nil {
			t.Fatal(err)
		}
		allowed, err := ParseAllowedSigners([]byte("bob@example.com,role=verifier " + pubLine + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		stmt := &oath.InTotoStatement{
			Type:          oath.InTotoStatementTypeV1,
			Subject:       []oath.InTotoSubject{{Name: "m", Digest: map[string]string{"sha256": strings.Repeat("a", 64)}}},
			PredicateType: oath.PredicateTypeAdmission,
			Predicate:     json.RawMessage(`{"ok":true}`),
		}
		// Wrong namespace for PredicateTypeAdmission MUST fail at SignStatement.
		if _, err := SignStatement(stmt, oath.SSHSIGNamespaceVerifier, "", priv); err == nil {
			t.Fatal("mismatched predicateType/namespace MUST be rejected")
		}
		// Non-object predicate MUST fail.
		badPred := *stmt
		badPred.Predicate = json.RawMessage(`null`)
		if _, err := SignStatement(&badPred, oath.SSHSIGNamespaceAdmission, "", priv); err == nil {
			t.Fatal("null predicate MUST be rejected")
		}
		// Empty requiredRoles MUST fail closed.
		env, err := SignStatement(stmt, oath.SSHSIGNamespaceAdmission, "", priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := VerifyEnvelope(env, oath.SSHSIGNamespaceAdmission, allowed, nil); err == nil {
			t.Fatal("empty requiredRoles MUST fail closed")
		}
	})

	t.Run("P0-05_P0-12_WaiverAllowlistWildcardAndCryptoQuorum", func(t *testing.T) {
		now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
		exp := now.Add(time.Hour)
		pol := &oath.Policy{
			ProjectID:            "proj/oath",
			TargetRef:            "refs/heads/main",
			Digest:               strings.Repeat("a", 64),
			RequirePersonalSig:   true,
			RequiredReviewQuorum: 2,
		}
		w := &oath.Waiver{
			SchemaVersion:       oath.SchemaVersionWaiver,
			WaiverID:            "w-1",
			ProjectID:           pol.ProjectID,
			TargetRef:           pol.TargetRef,
			BaseCommit:          strings.Repeat("1", 40),
			CandidateCommit:     strings.Repeat("2", 40),
			TreeDigest:          strings.Repeat("3", 40),
			DiffDigest:          strings.Repeat("4", 64),
			OldPolicyDigest:     pol.Digest,
			NewPolicyDigest:     pol.Digest,
			OldSpecDigest:       strings.Repeat("c", 64),
			NewSpecDigest:       strings.Repeat("c", 64),
			AffectedControls:    []string{"go.mod"},
			PermittedChange:     "bump go.mod",
			Reason:              "security",
			SignerID:            "alice@example.com",
			SignerRole:          "ai-agent", // non-allowlisted role!
			PersonalProofRef:    "sig-1",
			QuorumSigners:       []string{"alice@example.com", "bob@example.com"},
			ExpiresAt:           &exp,
			OneUse:              true,
			DistinctFromMeaning: true,
		}
		assertReasonCode(t, ValidateWaiver(w, pol, w.BaseCommit, w.CandidateCommit, w.TreeDigest, w.DiffDigest, now), oath.ReasonWaiverInvalid)

		// Wildcard "*" in AffectedControls MUST be rejected.
		w2 := *w
		w2.SignerRole = "maintainer"
		w2.AffectedControls = []string{"*"}
		assertReasonCode(t, ValidateWaiver(&w2, pol, w.BaseCommit, w.CandidateCommit, w.TreeDigest, w.DiffDigest, now), oath.ReasonWaiverInvalid)

		// Single cryptographic signer CANNOT satisfy quorum=2 even if JSON QuorumSigners claims 2!
		w3 := *w
		w3.SignerRole = "maintainer"
		oneSigner := []oath.SignerIdentity{{Principal: "alice@example.com", Role: "maintainer"}}
		assertReasonCode(t, ValidateWaiverCryptoContext(&w3, pol, w.BaseCommit, w.CandidateCommit, w.TreeDigest, w.DiffDigest, w.OldSpecDigest, w.NewSpecDigest, w.NewPolicyDigest, oneSigner, now), oath.ReasonWaiverInvalid)

		// Two distinct cryptographic signers satisfy quorum=2.
		twoSigners := []oath.SignerIdentity{
			{Principal: "alice@example.com", Role: "maintainer"},
			{Principal: "bob@example.com", Role: "maintainer"},
		}
		if err := ValidateWaiverCryptoContext(&w3, pol, w.BaseCommit, w.CandidateCommit, w.TreeDigest, w.DiffDigest, w.OldSpecDigest, w.NewSpecDigest, w.NewPolicyDigest, twoSigners, now); err != nil {
			t.Fatalf("expected valid 2-signer quorum, got %v", err)
		}
	})

	t.Run("P1-13_AdmissionReceiptLandedAndNonTerminal", func(t *testing.T) {
		badLanded := oath.AdmissionReceipt{
			SchemaVersion:        oath.SchemaVersionAdmission,
			ProjectID:            "p",
			TargetRef:            "refs/heads/main",
			BaseCommit:           strings.Repeat("1", 40),
			CandidateCommit:      strings.Repeat("2", 40),
			CandidateTree:        strings.Repeat("3", 40),
			SourceManifestDigest: strings.Repeat("4", 64),
			View:                 oath.AuthoritativeView{Mode: "git_only", BaseCommit: strings.Repeat("1", 40), ViewDigest: strings.Repeat("5", 64)},
			ActivePolicyDigest:   strings.Repeat("6", 64),
			ProposedPolicyDigest: strings.Repeat("6", 64),
			ExpectedSpecDigest:   strings.Repeat("a", 64),
			ActualSpecDigest:     strings.Repeat("a", 64),
			Status:               oath.StatusLanded,
			IssuedAt:             time.Now().UTC(),
		}
		// Missing inventory/sealed runs on StatusLanded MUST be rejected!
		_, err := ValidateAdmissionReceipt(mustMarshal(t, badLanded))
		assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)

		// Non-terminal status inside AdmissionReceipt MUST be rejected!
		badStatus := badLanded
		badStatus.Status = oath.StatusReviewRequired
		_, err = ValidateAdmissionReceipt(mustMarshal(t, badStatus))
		assertReasonCode(t, err, oath.ReasonInvalidSignatureOrSchema)
	})

	t.Run("P1-14_P2-02_SanitizePolicyViolationsAndNestedXSS", func(t *testing.T) {
		f := SanitizePeerFinding(oath.DiagnosticFinding{
			ReasonCode:     oath.ReasonProhibitedControlMutation,
			CaseID:         "secret/case",
			Path:           "conftest.py",
			Counterexample: "secret payload",
		}, false)
		if f.CaseID != "" || f.Path != "" || f.Counterexample != "" {
			t.Fatalf("policy-violation code leaked fields when hidden=false: %+v", f)
		}

		f2 := SanitizePeerFinding(oath.DiagnosticFinding{
			ReasonCode:     oath.ReasonRequiredCaseFailed,
			Counterexample: "<scr<script>ipt>alert(1)</scr</script>ipt> `rm -rf /`",
		}, false)
		if strings.Contains(strings.ToLower(f2.Counterexample), "<script") || strings.Contains(f2.Counterexample, "`") {
			t.Fatalf("nested markup/backtick survived sanitization: %q", f2.Counterexample)
		}
	})
}
