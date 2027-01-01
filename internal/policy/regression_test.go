package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func regSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func makeSignedRegressionEnvelope(t *testing.T, ptr RegressionSetPointer, priv any, keyID string) *oath.DSSEEnvelope {
	t.Helper()
	raw, err := json.Marshal(ptr)
	if err != nil {
		t.Fatalf("marshal regression pointer: %v", err)
	}
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{Name: ptr.ProjectID, Digest: map[string]string{"sha256": ptr.SetDigest}},
		},
		PredicateType: oath.PredicateTypeSpecChange,
		Predicate:     raw,
	}
	env, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceSpec, keyID, priv)
	if err != nil {
		t.Fatalf("SignStatement: %v", err)
	}
	return env
}

func TestVerifyAndBindRegressionPointerInvalidatesViewAtSameBase(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	_, priv, pubLine, err := receipt.GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	_, keyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
	maintainer := oath.SignerIdentity{
		Principal:  "alice",
		Role:       "maintainer",
		PublicKey:  pubLine,
		KeyID:      keyID,
		Namespaces: []string{oath.SSHSIGNamespaceSpec},
	}

	baseView := oath.AuthoritativeView{
		Mode:         "git_only",
		BaseCommit:   "1111111111111111111111111111111111111111",
		LedgerCommit: "2222222222222222222222222222222222222222",
		ViewDigest:   regSHA256("initial-view"),
	}

	casesV1 := []RegressionCaseEntry{
		{
			CaseID:                     "REG-001",
			Title:                      "boundary overflow regression",
			Confirmed:                  true,
			ConfirmedBy:                "alice",
			ConfirmationEvidenceDigest: regSHA256("repro-1"),
			Severity:                   "high",
		},
	}
	setDigestV1, err := ComputeRegressionSetDigest(casesV1)
	if err != nil {
		t.Fatalf("ComputeRegressionSetDigest: %v", err)
	}
	ptrV1 := RegressionSetPointer{
		SchemaVersion: SchemaVersionRegressionSet,
		ProjectID:     "proj-oath",
		TargetRef:     "refs/heads/main",
		Revision:      1,
		SetDigest:     setDigestV1,
		Cases:         casesV1,
		PublishedAt:   now.Add(-time.Minute),
		ExpiresAt:     &exp,
	}
	envV1 := makeSignedRegressionEnvelope(t, ptrV1, priv, keyID)

	boundV1, err := VerifyAndBindRegressionPointer(envV1, []oath.SignerIdentity{maintainer}, baseView, "proj-oath", "refs/heads/main", now)
	if err != nil {
		t.Fatalf("VerifyAndBindRegressionPointer v1: %v", err)
	}
	if boundV1.View.RegressionSetRevision != "1" || boundV1.View.RegressionSetDigest != setDigestV1 || boundV1.View.ViewDigest == baseView.ViewDigest {
		t.Fatalf("expected fresh ViewDigest & RegressionSetDigest bound to rev 1, got %+v", boundV1.View)
	}
	// Canonical helper matches bound view digest.
	canonVD, err := ComputeAuthoritativeViewDigest(boundV1.View)
	if err != nil || canonVD != boundV1.View.ViewDigest {
		t.Fatalf("ComputeAuthoritativeViewDigest mismatch: %s vs %s err=%v", canonVD, boundV1.View.ViewDigest, err)
	}

	// Idempotent replay of the exact same revision & digest succeeds.
	if _, err := VerifyAndBindRegressionPointer(envV1, []oath.SignerIdentity{maintainer}, boundV1.View, "proj-oath", "refs/heads/main", now); err != nil {
		t.Fatalf("expected idempotent replay of identical rev 1 to succeed, got %v", err)
	}

	// Same-revision equivocation (different case set at revision 1) MUST be rejected (P0-05)!
	equivCases := append(casesV1, RegressionCaseEntry{
		CaseID:                     "REG-EQUIV",
		Confirmed:                  true,
		ConfirmedBy:                "alice",
		ConfirmationEvidenceDigest: regSHA256("repro-equiv"),
	})
	equivDigest, _ := ComputeRegressionSetDigest(equivCases)
	ptrEquiv := ptrV1
	ptrEquiv.SetDigest = equivDigest
	ptrEquiv.Cases = equivCases
	envEquiv := makeSignedRegressionEnvelope(t, ptrEquiv, priv, keyID)
	if _, err := VerifyAndBindRegressionPointer(envEquiv, []oath.SignerIdentity{maintainer}, boundV1.View, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected same-revision equivocation to be rejected")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusPolicyViolation || ge.ReasonCode != oath.ReasonAuthoritativeConflict {
			t.Fatalf("expected policy_violation/authoritative_conflict, got %v", err)
		}
	}

	// Non-numeric prior RegressionSetRevision MUST fail closed (P0-05)!
	nonNumView := baseView
	nonNumView.RegressionSetRevision = "v99"
	if _, err := VerifyAndBindRegressionPointer(envV1, []oath.SignerIdentity{maintainer}, nonNumView, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected non-numeric RegressionSetRevision to fail closed")
	}

	// Cross-project and cross-branch replay MUST be rejected (P0-05)!
	if _, err := VerifyAndBindRegressionPointer(envV1, []oath.SignerIdentity{maintainer}, baseView, "other-proj", "refs/heads/main", now); err == nil {
		t.Fatal("expected cross-project regression pointer replay to be rejected")
	}
	if _, err := VerifyAndBindRegressionPointer(envV1, []oath.SignerIdentity{maintainer}, baseView, "proj-oath", "refs/heads/other", now); err == nil {
		t.Fatal("expected cross-branch regression pointer replay to be rejected")
	}
	if _, err := VerifyAndBindRegressionPointer(envV1, []oath.SignerIdentity{maintainer}, baseView, "", "refs/heads/main", now); err == nil {
		t.Fatal("expected empty expectedProjectID to fail closed")
	}

	// Advancing revision at the EXACT SAME BaseCommit MUST produce a different ViewDigest (R10, R42)!
	casesV2 := append(casesV1, RegressionCaseEntry{
		CaseID:                     "REG-002",
		Title:                      "duplicate key bypass regression",
		Confirmed:                  true,
		ConfirmedBy:                "alice",
		ConfirmationEvidenceDigest: regSHA256("repro-2"),
	})
	setDigestV2, _ := ComputeRegressionSetDigest(casesV2)
	ptrV2 := ptrV1
	ptrV2.Revision = 2
	ptrV2.SetDigest = setDigestV2
	ptrV2.Cases = casesV2
	envV2 := makeSignedRegressionEnvelope(t, ptrV2, priv, keyID)

	boundV2, err := VerifyAndBindRegressionPointer(envV2, []oath.SignerIdentity{maintainer}, boundV1.View, "proj-oath", "refs/heads/main", now)
	if err != nil {
		t.Fatalf("VerifyAndBindRegressionPointer v2: %v", err)
	}
	if boundV2.View.RegressionSetRevision != "2" || boundV2.View.ViewDigest == boundV1.View.ViewDigest {
		t.Fatalf("advancing regression-set revision at same B MUST change ViewDigest: v1=%s v2=%s",
			boundV1.View.ViewDigest, boundV2.View.ViewDigest)
	}

	// Rollback from revision 2 back to revision 1 MUST be rejected!
	if _, err := VerifyAndBindRegressionPointer(envV1, []oath.SignerIdentity{maintainer}, boundV2.View, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected regression-set revision rollback to be rejected")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.Status != oath.StatusStale {
			t.Fatalf("expected stale error on rollback, got %v", err)
		}
	}
}

func TestVerifyAndBindRegressionPointerRejectsUnconfirmedUnauthorizedAndBadTimestamps(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	_, priv, pubLine, _ := receipt.GenerateEd25519Keypair()
	_, keyID, _ := receipt.ParseOpenSSHPublicKey(pubLine)
	maintainer := oath.SignerIdentity{
		Principal:  "alice",
		Role:       "maintainer",
		PublicKey:  pubLine,
		KeyID:      keyID,
		Namespaces: []string{oath.SSHSIGNamespaceSpec},
	}
	baseView := oath.AuthoritativeView{
		Mode:       "git_only",
		BaseCommit: "1111111111111111111111111111111111111111",
		ViewDigest: regSHA256("v0"),
	}

	// 1. Unconfirmed failure report MUST be rejected!
	unconfCases := []RegressionCaseEntry{
		{
			CaseID:                     "REG-UNCONF",
			Confirmed:                  false,
			ConfirmedBy:                "alice",
			ConfirmationEvidenceDigest: regSHA256("report"),
		},
	}
	d1, _ := ComputeRegressionSetDigest(unconfCases)
	env1 := makeSignedRegressionEnvelope(t, RegressionSetPointer{
		SchemaVersion: SchemaVersionRegressionSet,
		ProjectID:     "proj-oath",
		TargetRef:     "refs/heads/main",
		Revision:      1,
		SetDigest:     d1,
		Cases:         unconfCases,
		PublishedAt:   now.Add(-time.Minute),
		ExpiresAt:     &exp,
	}, priv, keyID)
	if _, err := VerifyAndBindRegressionPointer(env1, []oath.SignerIdentity{maintainer}, baseView, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected unconfirmed failure report to be rejected")
	}

	// 2. Revoked signer MUST be rejected!
	goodCases := []RegressionCaseEntry{
		{
			CaseID:                     "REG-GOOD",
			Confirmed:                  true,
			ConfirmedBy:                "alice",
			ConfirmationEvidenceDigest: regSHA256("proof"),
		},
	}
	d2, _ := ComputeRegressionSetDigest(goodCases)
	env2 := makeSignedRegressionEnvelope(t, RegressionSetPointer{
		SchemaVersion: SchemaVersionRegressionSet,
		ProjectID:     "proj-oath",
		TargetRef:     "refs/heads/main",
		Revision:      1,
		SetDigest:     d2,
		Cases:         goodCases,
		PublishedAt:   now.Add(-time.Minute),
		ExpiresAt:     &exp,
	}, priv, keyID)
	revoked := maintainer
	revoked.Revoked = true
	if _, err := VerifyAndBindRegressionPointer(env2, []oath.SignerIdentity{revoked}, baseView, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected revoked signer to be rejected")
	}

	// 3. Unauthorized role (verifier/agent) MUST be rejected!
	agent := maintainer
	agent.Role = "agent"
	if _, err := VerifyAndBindRegressionPointer(env2, []oath.SignerIdentity{agent}, baseView, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected unauthorized agent role to be rejected")
	}

	// 4. Tampered set_digest mismatch MUST be rejected!
	badPtr := RegressionSetPointer{
		SchemaVersion: SchemaVersionRegressionSet,
		ProjectID:     "proj-oath",
		TargetRef:     "refs/heads/main",
		Revision:      1,
		SetDigest:     regSHA256("wrong-digest"),
		Cases:         goodCases,
		PublishedAt:   now.Add(-time.Minute),
		ExpiresAt:     &exp,
	}
	envBad := makeSignedRegressionEnvelope(t, badPtr, priv, keyID)
	if _, err := VerifyAndBindRegressionPointer(envBad, []oath.SignerIdentity{maintainer}, baseView, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected mismatched set_digest to be rejected")
	}

	// 5. Future PublishedAt MUST be rejected (P1-06)!
	futurePub := RegressionSetPointer{
		SchemaVersion: SchemaVersionRegressionSet,
		ProjectID:     "proj-oath",
		TargetRef:     "refs/heads/main",
		Revision:      1,
		SetDigest:     d2,
		Cases:         goodCases,
		PublishedAt:   now.Add(10 * time.Minute),
		ExpiresAt:     &exp,
	}
	if _, err := VerifyAndBindRegressionPointer(makeSignedRegressionEnvelope(t, futurePub, priv, keyID), []oath.SignerIdentity{maintainer}, baseView, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected future PublishedAt to be rejected")
	}

	// 6. ExpiresAt <= PublishedAt MUST be rejected (P1-06)!
	pub := now.Add(-time.Minute)
	badExp := pub
	invalidExpPtr := RegressionSetPointer{
		SchemaVersion: SchemaVersionRegressionSet,
		ProjectID:     "proj-oath",
		TargetRef:     "refs/heads/main",
		Revision:      1,
		SetDigest:     d2,
		Cases:         goodCases,
		PublishedAt:   pub,
		ExpiresAt:     &badExp,
	}
	if _, err := VerifyAndBindRegressionPointer(makeSignedRegressionEnvelope(t, invalidExpPtr, priv, keyID), []oath.SignerIdentity{maintainer}, baseView, "proj-oath", "refs/heads/main", now); err == nil {
		t.Fatal("expected ExpiresAt <= PublishedAt to be rejected")
	}
}
