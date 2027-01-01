package provenance

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func tier2Props(heldOut bool) oath.IsolationProperties {
	return oath.IsolationProperties{
		EphemeralSandbox:       true,
		ReadOnlyInputs:         true,
		PrivateWritableOutputs: true,
		CleanHomeTmp:           true,
		NetworkDenied:          true,
		ResourceLimitsEnforced: true,
		ExternalSupervisor:     true,
		HeldOutController:      heldOut,
	}
}

func makeProducerSigner(t *testing.T, principal, role, ns string, revoked bool) (ed25519.PrivateKey, oath.SignerIdentity) {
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
		Principal:  principal,
		Role:       role,
		PublicKey:  pubLine,
		KeyID:      keyID,
		Revoked:    revoked,
		Namespaces: []string{ns},
	}
}

func makeMapping(producerID, keyID, ns string, roles []string, verified bool) ProducerMapping {
	return ProducerMapping{
		ProducerID:           producerID,
		SchemaFormat:         SchemaVersionProvenance,
		AllowedNamespace:     ns,
		AuthorizedRoles:      roles,
		AuthorizedKeyIDs:     []string{keyID},
		BuildInputsField:     "build_inputs_digest",
		InvocationField:      "invocation_digest",
		EnvironmentField:     "environment_digest",
		IsolationTierField:   "actual_isolation_tier",
		TrustDomainField:     "trust_domain",
		ArchiveManifestField: "archive_manifest",
		MachineVerified:      verified,
	}
}

func signProv(t *testing.T, rec ProvenanceRecord, priv ed25519.PrivateKey, keyID string) *oath.DSSEEnvelope {
	t.Helper()
	env, err := SignProvenanceRecord(rec, keyID, priv)
	if err != nil {
		t.Fatalf("SignProvenanceRecord: %v", err)
	}
	return env
}

func signRawStatement(t *testing.T, rec ProvenanceRecord, priv ed25519.PrivateKey, keyID, ns, predType string) *oath.DSSEEnvelope {
	t.Helper()
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal provenance: %v", err)
	}
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{Name: rec.ArtifactName, Digest: map[string]string{"sha256": rec.ArtifactSHA256}},
		},
		PredicateType: predType,
		Predicate:     raw,
	}
	env, err := receipt.SignStatement(stmt, ns, keyID, priv)
	if err != nil {
		t.Fatalf("SignStatement: %v", err)
	}
	return env
}

func TestVerifyCrossJobImportPositiveAndPolicyGate(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	artifact := []byte("compiled-binary-payload-v1")
	archive := []ArchiveMember{
		{Path: "bin/oath", Mode: "0755", Size: oath.Counter(len(artifact)), SHA256: sha256Hex(artifact)},
		{Path: "bin/oath-link", Mode: "120000", Size: 4, SHA256: sha256Hex([]byte("oath")), SymlinkTarget: "oath"},
	}
	priv, signer := makeProducerSigner(t, "builder-prod", "verifier", oath.SSHSIGNamespaceProvenance, false)
	rec := ProvenanceRecord{
		SchemaVersion:        SchemaVersionProvenance,
		ProducerID:           "ci-builder-1",
		StandardClaim:        "SLSA v1.0",
		ProjectID:            "proj-oath",
		Profile:              "go-default",
		Purpose:              "ci-gate",
		ArtifactName:         "oath.tar",
		ArtifactSHA256:       sha256Hex(artifact),
		ArtifactSize:         oath.Counter(len(artifact)),
		BuildInputsDigest:    sha256Hex([]byte("inputs")),
		InvocationDigest:     sha256Hex([]byte("invoc")),
		EnvironmentDigest:    sha256Hex([]byte("env")),
		ActualIsolationTier:  oath.Tier2,
		ActualIsolationProps: tier2Props(false),
		TrustDomain:          "protected-ci",
		ArchiveManifest:      archive,
		IssuedAt:             now.Add(-time.Minute),
		ExpiresAt:            &exp,
	}
	env := signProv(t, rec, priv, signer.KeyID)

	req := ImportVerifyRequest{
		Policy:                    &oath.Policy{ProjectID: "proj-oath", AllowCrossJobImport: false},
		ProjectID:                 "proj-oath",
		Profile:                   "go-default",
		Purpose:                   "ci-gate",
		RequiredTier:              oath.Tier2,
		RequiredTrustDomain:       "protected-ci",
		ExpectedBuildInputsDigest: rec.BuildInputsDigest,
		ExpectedInvocationDigest:  rec.InvocationDigest,
		ExpectedEnvironmentDigest: rec.EnvironmentDigest,
		AuthenticatedTransport:    true,
		ProducerMappings:          []ProducerMapping{makeMapping("ci-builder-1", signer.KeyID, oath.SSHSIGNamespaceProvenance, []string{"verifier"}, true)},
		AllowedSigners:            []oath.SignerIdentity{signer},
		Now:                       now,
	}

	// 1. Policy disabled -> ReasonCrossJobImportUnsupported.
	if _, err := VerifyCrossJobImport(env, artifact, archive, req); err == nil {
		t.Fatal("expected rejection when AllowCrossJobImport is false")
	} else {
		var ge *oath.GateError
		if !errors.As(err, &ge) || ge.ReasonCode != oath.ReasonCrossJobImportUnsupported {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	// 2. Policy enabled -> verified positive path.
	req.Policy.AllowCrossJobImport = true
	got, err := VerifyCrossJobImport(env, artifact, archive, req)
	if err != nil {
		t.Fatalf("expected valid cross-job import, got err=%v", err)
	}
	if got.ArtifactSHA256 != rec.ArtifactSHA256 || got.ProducerID != "ci-builder-1" {
		t.Fatalf("unexpected provenance record: %+v", got)
	}

	// 3. Agent-writable cache rejected regardless of valid signature!
	reqAgent := req
	reqAgent.FromAgentWritableCache = true
	if _, err := VerifyCrossJobImport(env, artifact, archive, reqAgent); err == nil {
		t.Fatal("expected agent-writable cache import to be rejected")
	}

	// 4. Missing DSSE envelope rejected even over authenticated transport!
	if _, err := VerifyCrossJobImport(nil, artifact, archive, req); err == nil {
		t.Fatal("expected missing provenance envelope to be rejected even on authenticated transport")
	}

	// 5. Non-provenance predicateType rejected (P1-01).
	vPriv, vSigner := makeProducerSigner(t, "builder-v", "verifier", oath.SSHSIGNamespaceVerifier, false)
	wrongEnv := signRawStatement(t, rec, vPriv, vSigner.KeyID, oath.SSHSIGNamespaceVerifier, oath.PredicateTypeVerifierOutcome)
	wrongReq := req
	wrongReq.AllowedSigners = []oath.SignerIdentity{vSigner}
	wrongReq.ProducerMappings = []ProducerMapping{makeMapping("ci-builder-1", vSigner.KeyID, oath.SSHSIGNamespaceVerifier, []string{"verifier"}, true)}
	if _, err := VerifyCrossJobImport(wrongEnv, artifact, archive, wrongReq); err == nil {
		t.Fatal("expected non-provenance predicateType/namespace to be rejected")
	}

	// 6. Expected build_inputs_digest mismatch rejected (P1-01).
	badPin := req
	badPin.ExpectedBuildInputsDigest = sha256Hex([]byte("different-inputs"))
	if _, err := VerifyCrossJobImport(env, artifact, archive, badPin); err == nil {
		t.Fatal("expected mismatched ExpectedBuildInputsDigest to be rejected")
	}

	// 7. Policy HardFloors enforced even when req.RequiredTier == 0 (P1-01).
	floorReq := req
	floorReq.RequiredTier = oath.Tier0
	floorReq.Policy = &oath.Policy{
		ProjectID:           "proj-oath",
		AllowCrossJobImport: true,
		HardFloors: oath.AssuranceDimensions{
			MinIsolationTier:     oath.Tier3,
			RequireVerifiedTier2: true,
		},
	}
	if _, err := VerifyCrossJobImport(env, artifact, archive, floorReq); err == nil {
		t.Fatal("expected policy.HardFloors.MinIsolationTier=Tier3 to reject Tier2 provenance when req.RequiredTier==0")
	}

	// 8. ProducerMapping schema_format mismatch rejected (P1-01).
	badSchema := req
	badSchema.ProducerMappings = []ProducerMapping{makeMapping("ci-builder-1", signer.KeyID, oath.SSHSIGNamespaceProvenance, []string{"verifier"}, true)}
	badSchema.ProducerMappings[0].SchemaFormat = "other.format/v9"
	if _, err := VerifyCrossJobImport(env, artifact, archive, badSchema); err == nil {
		t.Fatal("expected producer mapping schema_format mismatch to be rejected")
	}

	// 9. Non-64-hex build_inputs_digest rejected (P1-01).
	badDigestRec := rec
	badDigestRec.BuildInputsDigest = "not-a-sha256"
	badDigestReq := req
	badDigestReq.ExpectedBuildInputsDigest = ""
	if _, err := VerifyCrossJobImport(signProv(t, badDigestRec, priv, signer.KeyID), artifact, archive, badDigestReq); err == nil {
		t.Fatal("expected non-64-hex build_inputs_digest to be rejected")
	}
}

func TestVerifyCrossJobImportProducerMappingAndTier3ColdStart(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	artifact := []byte("layer-or-binary")
	archive := []ArchiveMember{
		{Path: "bin/app", Mode: "0755", Size: oath.Counter(len(artifact)), SHA256: sha256Hex(artifact)},
	}
	priv, signer := makeProducerSigner(t, "human-pub", "publisher", oath.SSHSIGNamespaceProvenance, false)
	rec := ProvenanceRecord{
		SchemaVersion:        SchemaVersionProvenance,
		ProducerID:           "unmapped-slsa",
		StandardClaim:        "SLSA v1.0",
		ProjectID:            "proj-oath",
		Profile:              "go-default",
		Purpose:              "ci-gate",
		ArtifactName:         "layer.tar",
		ArtifactSHA256:       sha256Hex(artifact),
		ArtifactSize:         oath.Counter(len(artifact)),
		BuildInputsDigest:    sha256Hex([]byte("inputs")),
		InvocationDigest:     sha256Hex([]byte("invoc")),
		EnvironmentDigest:    sha256Hex([]byte("env")),
		ActualIsolationTier:  oath.Tier3,
		ActualIsolationProps: tier2Props(true),
		TrustDomain:          "held-out",
		ImmutableBaseLayer:   false,
		HumanSigned:          false,
		ArchiveManifest:      archive,
		IssuedAt:             now.Add(-time.Minute),
		ExpiresAt:            &exp,
	}
	env := signProv(t, rec, priv, signer.KeyID)
	req := ImportVerifyRequest{
		Policy:              &oath.Policy{ProjectID: "proj-oath", AllowCrossJobImport: true},
		ProjectID:           "proj-oath",
		Profile:             "go-default",
		Purpose:             "ci-gate",
		RequiredTier:        oath.Tier3,
		RequiredTrustDomain: "held-out",
		ProducerMappings:    []ProducerMapping{makeMapping("qualified-builder", signer.KeyID, oath.SSHSIGNamespaceProvenance, []string{"publisher"}, true)},
		AllowedSigners:      []oath.SignerIdentity{signer},
		Now:                 now,
	}

	// Standard label "SLSA v1.0" alone MUST NOT qualify an unmapped producer.
	if _, err := VerifyCrossJobImport(env, artifact, archive, req); err == nil {
		t.Fatal("expected unmapped SLSA v1.0 producer to be rejected")
	}

	// Mutable build import in Tier 3 rejected even with qualified mapping!
	rec.ProducerID = "qualified-builder"
	env = signProv(t, rec, priv, signer.KeyID)
	if _, err := VerifyCrossJobImport(env, artifact, archive, req); err == nil {
		t.Fatal("expected mutable Tier 3 import to be rejected")
	}

	// Human-signed immutable base image layer succeeds in Tier 3!
	rec.ImmutableBaseLayer = true
	rec.HumanSigned = true
	env = signProv(t, rec, priv, signer.KeyID)
	if _, err := VerifyCrossJobImport(env, artifact, archive, req); err != nil {
		t.Fatalf("expected human-signed immutable base layer to pass in Tier 3, got %v", err)
	}

	// Verifier (non-human) role CANNOT sign immutable Tier 3 base image layer.
	vPriv, vSigner := makeProducerSigner(t, "ci-bot", "verifier", oath.SSHSIGNamespaceProvenance, false)
	vEnv := signProv(t, rec, vPriv, vSigner.KeyID)
	vReq := req
	vReq.ProducerMappings = []ProducerMapping{makeMapping("qualified-builder", vSigner.KeyID, oath.SSHSIGNamespaceProvenance, []string{"verifier"}, true)}
	vReq.AllowedSigners = []oath.SignerIdentity{vSigner}
	if _, err := VerifyCrossJobImport(vEnv, artifact, archive, vReq); err == nil {
		t.Fatal("expected non-human verifier role to be rejected for Tier 3 immutable base layer")
	}
}

func TestVerifyCrossJobImportArchiveManifestAttacks(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(time.Hour)
	artifact := []byte("archive-bytes")
	priv, signer := makeProducerSigner(t, "builder", "verifier", oath.SSHSIGNamespaceProvenance, false)
	baseReq := ImportVerifyRequest{
		Policy:              &oath.Policy{ProjectID: "proj-oath", AllowCrossJobImport: true},
		ProjectID:           "proj-oath",
		Profile:             "go-default",
		Purpose:             "ci-gate",
		RequiredTier:        oath.Tier2,
		RequiredTrustDomain: "protected-ci",
		ProducerMappings:    []ProducerMapping{makeMapping("builder-1", signer.KeyID, oath.SSHSIGNamespaceProvenance, []string{"verifier"}, true)},
		AllowedSigners:      []oath.SignerIdentity{signer},
		Now:                 now,
	}

	goodHash := sha256Hex([]byte("file-a"))
	cases := []struct {
		name     string
		attested []ArchiveMember
		actual   []ArchiveMember
	}{
		{
			name:     "empty_manifest_with_nonempty_artifact",
			attested: []ArchiveMember{},
			actual:   []ArchiveMember{},
		},
		{
			name:     "duplicate_path",
			attested: []ArchiveMember{{Path: "a", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "a", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "a", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "a", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "case_collision",
			attested: []ArchiveMember{{Path: "Bin/App", Mode: "0755", Size: 6, SHA256: goodHash}, {Path: "bin/app", Mode: "0755", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "Bin/App", Mode: "0755", Size: 6, SHA256: goodHash}, {Path: "bin/app", Mode: "0755", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "parent_dir_case_collision",
			attested: []ArchiveMember{{Path: "Bin/a", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "bin/b", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "Bin/a", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "bin/b", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "nfc_nfd_collision",
			attested: []ArchiveMember{{Path: "caf\u00e9", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "cafe\u0301", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "caf\u00e9", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "cafe\u0301", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "unicode_case_fold_eszett",
			attested: []ArchiveMember{{Path: "straße", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "STRASSE", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "straße", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "STRASSE", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "windows_trailing_dot_collision",
			attested: []ArchiveMember{{Path: "bin/app", Mode: "0755", Size: 6, SHA256: goodHash}, {Path: "bin/app.", Mode: "0755", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "bin/app", Mode: "0755", Size: 6, SHA256: goodHash}, {Path: "bin/app.", Mode: "0755", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "windows_drive_letter",
			attested: []ArchiveMember{{Path: "C:evil", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "C:evil", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "invalid_utf8_path",
			attested: []ArchiveMember{{Path: "bin/\xffbad", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "bin/\xffbad", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "control_char_path",
			attested: []ArchiveMember{{Path: "bin/a\x07b", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "bin/a\x07b", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "file_vs_dir_collision",
			attested: []ArchiveMember{{Path: "dir", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "dir/child", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "dir", Mode: "0644", Size: 6, SHA256: goodHash}, {Path: "dir/child", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "chained_dir_prefix_symlink_escape",
			attested: []ArchiveMember{{Path: "a/d1", Mode: "120000", Size: 2, SHA256: goodHash, SymlinkTarget: ".."}, {Path: "a/d2", Mode: "120000", Size: 5, SHA256: goodHash, SymlinkTarget: "d1/.."}},
			actual:   []ArchiveMember{{Path: "a/d1", Mode: "120000", Size: 2, SHA256: goodHash, SymlinkTarget: ".."}, {Path: "a/d2", Mode: "120000", Size: 5, SHA256: goodHash, SymlinkTarget: "d1/.."}},
		},
		{
			name:     "file_under_symlink_ancestor",
			attested: []ArchiveMember{{Path: "a/d1", Mode: "120000", Size: 1, SHA256: goodHash, SymlinkTarget: "."}, {Path: "a/d1/payload", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "a/d1", Mode: "120000", Size: 1, SHA256: goodHash, SymlinkTarget: "."}, {Path: "a/d1/payload", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "disallowed_setuid_mode",
			attested: []ArchiveMember{{Path: "bin/su", Mode: "4755", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "bin/su", Mode: "4755", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "dotdot_traversal",
			attested: []ArchiveMember{{Path: "../evil", Mode: "0644", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "../evil", Mode: "0644", Size: 6, SHA256: goodHash}},
		},
		{
			name:     "escaping_symlink",
			attested: []ArchiveMember{{Path: "bin/link", Mode: "120000", Size: 11, SHA256: goodHash, SymlinkTarget: "../../etc/x"}},
			actual:   []ArchiveMember{{Path: "bin/link", Mode: "120000", Size: 11, SHA256: goodHash, SymlinkTarget: "../../etc/x"}},
		},
		{
			name:     "digest_mismatch",
			attested: []ArchiveMember{{Path: "bin/app", Mode: "0755", Size: 6, SHA256: goodHash}},
			actual:   []ArchiveMember{{Path: "bin/app", Mode: "0755", Size: 6, SHA256: sha256Hex([]byte("tampered"))}},
		},
		{
			name:     "extra_unattested_member",
			attested: []ArchiveMember{{Path: "bin/app", Mode: "0755", Size: 6, SHA256: goodHash}},
			actual: []ArchiveMember{
				{Path: "bin/app", Mode: "0755", Size: 6, SHA256: goodHash},
				{Path: "bin/sneaky", Mode: "0755", Size: 6, SHA256: goodHash},
			},
		},
	}

	for _, tc := range cases {
		rec := ProvenanceRecord{
			SchemaVersion:        SchemaVersionProvenance,
			ProducerID:           "builder-1",
			ProjectID:            "proj-oath",
			Profile:              "go-default",
			Purpose:              "ci-gate",
			ArtifactName:         "pkg.tar",
			ArtifactSHA256:       sha256Hex(artifact),
			ArtifactSize:         oath.Counter(len(artifact)),
			BuildInputsDigest:    sha256Hex([]byte("in")),
			InvocationDigest:     sha256Hex([]byte("inv")),
			EnvironmentDigest:    sha256Hex([]byte("env")),
			ActualIsolationTier:  oath.Tier2,
			ActualIsolationProps: tier2Props(false),
			TrustDomain:          "protected-ci",
			ArchiveManifest:      tc.attested,
			IssuedAt:             now.Add(-time.Minute),
			ExpiresAt:            &exp,
		}
		env := signProv(t, rec, priv, signer.KeyID)
		if _, err := VerifyCrossJobImport(env, artifact, tc.actual, baseReq); err == nil {
			t.Fatalf("case %s: expected archive manifest verification failure", tc.name)
		}
	}
}
