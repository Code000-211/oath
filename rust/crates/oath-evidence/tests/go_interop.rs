#![cfg(feature = "signing")]

//! Bidirectional Go <-> Rust cryptographic & wire interoperability test.
//!
//! Copies the unmodified Go `pkg/oath` and `internal/receipt` packages into a
//! disposable temp Go module so it never touches the repository, then cross-verifies:
//! 1. Go `SignSSHSIG` -> Rust `verify_sshsig` (AND byte-identical PEM output!)
//! 2. Rust `sign_sshsig` -> Go `VerifySSHSIG`
//! 3. Go `SignStatement` (DSSE v1 + in-toto v1 + RFC 8785 JCS) -> Rust `verify_envelope`
//! 4. Rust `sign_statement` -> Go `VerifyEnvelope`
//! 5. Go `ParseAllowedSigners` <-> Rust `parse_allowed_signers` + `format_allowed_signers_lines`
//! 6. Go-marshaled `VerifierOutcome` and `AdmissionReceipt` -> Rust strict validators

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use ed25519_dalek::SigningKey;
use oath_core::{
    AdmissionReceipt, AuthoritativeView, CaseOutcomeStatus, Counter, DSSEEnvelope, GateStatus,
    InTotoStatement, InTotoSubject, Inventory, InventoryCase, ObservedCase,
    PREDICATE_TYPE_ADMISSION, PREDICATE_TYPE_VERIFIER_OUTCOME, SCHEMA_VERSION_ADMISSION,
    SSHSIG_NAMESPACE_VERIFIER, IN_TOTO_STATEMENT_TYPE_V1,
};
use oath_evidence::{
    format_allowed_signers_lines, generate_ed25519_keypair, parse_allowed_signers,
    sign_admission_receipt_envelope, sign_sshsig, sign_statement, validate_admission_receipt,
    validate_verifier_outcome, verify_admission_receipt_envelope, verify_envelope, verify_sshsig,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Serialize, Deserialize)]
struct InteropBundle {
    go_seed_hex: String,
    go_pub_line: String,
    go_allowed_signers: String,
    go_msg_b64: String,
    go_sshsig_pem_b64: String,
    go_dsse_env_json: String,
    go_admission_env_json: String,
    go_outcome_json: String,
    rs_seed_hex: String,
    rs_pub_line: String,
    rs_allowed_signers: String,
    rs_msg_b64: String,
    rs_sshsig_pem_b64: String,
    rs_dsse_env_json: String,
    rs_admission_env_json: String,
}

fn copy_go_files(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("go")
            && !path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .ends_with("_test.go")
        {
            fs::copy(&path, dst.join(entry.file_name())).unwrap();
        }
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn setup_temp_go_module(dir: &Path) {
    let root = repo_root();
    copy_go_files(&root.join("pkg/oath"), &dir.join("pkg/oath"));
    copy_go_files(
        &root.join("internal/receipt"),
        &dir.join("internal/receipt"),
    );
    fs::write(
        dir.join("go.mod"),
        "module github.com/Code000-211/oath\n\ngo 1.24\n",
    )
    .unwrap();

    let main_go = r#"package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

type InteropBundle struct {
	GoSeedHex          string `json:"go_seed_hex"`
	GoPubLine          string `json:"go_pub_line"`
	GoAllowedSigners   string `json:"go_allowed_signers"`
	GoMsgB64           string `json:"go_msg_b64"`
	GoSSHSIGPemB64     string `json:"go_sshsig_pem_b64"`
	GoDSSEEnvJSON      string `json:"go_dsse_env_json"`
	GoAdmissionEnvJSON string `json:"go_admission_env_json"`
	GoOutcomeJSON      string `json:"go_outcome_json"`
	RsSeedHex          string `json:"rs_seed_hex"`
	RsPubLine          string `json:"rs_pub_line"`
	RsAllowedSigners   string `json:"rs_allowed_signers"`
	RsMsgB64           string `json:"rs_msg_b64"`
	RsSSHSIGPemB64     string `json:"rs_sshsig_pem_b64"`
	RsDSSEEnvJSON      string `json:"rs_dsse_env_json"`
	RsAdmissionEnvJSON string `json:"rs_admission_env_json"`
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	mode := os.Args[1]
	path := os.Args[2]
	switch mode {
	case "gen":
		pub, priv, pubLine, err := receipt.GenerateEd25519Keypair()
		must(err)
		seedHex := hex.EncodeToString(priv.Seed())
		msg := []byte("oath-go-rust-sshsig-interop-vector\nwith-binary-\x00-\xff-bytes")
		sigPEM, err := receipt.SignSSHSIG(priv, oath.SSHSIGNamespaceVerifier, msg)
		must(err)

		allowedLine := "go-verifier@ci role=publisher,namespaces=\"oath-verifier-v1,oath-admission-v1\" " + pubLine + "\n"
		stmt := &oath.InTotoStatement{
			Type: oath.InTotoStatementTypeV1,
			Subject: []oath.InTotoSubject{{
				Name:   "manifest.json",
				Digest: map[string]string{"sha256": strings.Repeat("a", 64)},
			}},
			PredicateType: oath.PredicateTypeVerifierOutcome,
			Predicate:     json.RawMessage(`{"z":2,"a":1,"nested":{"b":true,"a":[1,2,3]}}`),
		}
		dsseEnv, err := receipt.SignStatement(stmt, oath.SSHSIGNamespaceVerifier, "", priv)
		must(err)
		dsseJSON, err := json.Marshal(dsseEnv)
		must(err)

		inv := oath.Inventory{
			SchemaVersion: "oath.inventory/v1",
			Profile:       "go-default",
			Platform:      "linux/amd64",
			Cases:         []oath.InventoryCase{{ID: "TestA", Suite: "pkg", Leaf: "TestA", Purpose: "ci", Profile: "go-default"}},
		}
		rec := oath.AdmissionReceipt{
			SchemaVersion:        oath.SchemaVersionAdmission,
			ProjectID:            "proj/oath",
			TargetRef:            "refs/heads/main",
			BaseCommit:           strings.Repeat("1", 40),
			CandidateCommit:      strings.Repeat("2", 40),
			CandidateTree:        strings.Repeat("3", 40),
			SourceManifestDigest: strings.Repeat("4", 64),
			View:                 oath.AuthoritativeView{Mode: "git_only", BaseCommit: strings.Repeat("1", 40), ViewDigest: strings.Repeat("5", 64)},
			ActivePolicyDigest:   strings.Repeat("6", 64),
			ProposedPolicyDigest: strings.Repeat("6", 64),
			ExpectedSpecDigest:   strings.Repeat("7", 64),
			ActualSpecDigest:     strings.Repeat("7", 64),
			TrustEpoch:           1,
			RequiredProfiles:     []string{"go-default"},
			RequiredVerifiers:    []string{"gotest"},
			ExpectedInventory:    inv,
			ObservedCases:        []oath.ObservedCase{{ID: "TestA", Status: oath.CasePass, TerminalCount: 1}},
			NextInventory:        inv,
			SealedGroupIDs:       []string{"default"},
			SealedRunIDs:         []string{"run-1"},
			ImplEvidenceDigests:  []string{strings.Repeat("8", 64)},
			Status:               oath.StatusEligible,
			IssuedAt:             time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
		}
		recRaw, err := json.Marshal(rec)
		must(err)
		recCanon, err := receipt.CanonicalizeJSON(recRaw)
		must(err)
		admStmt := &oath.InTotoStatement{
			Type: oath.InTotoStatementTypeV1,
			Subject: []oath.InTotoSubject{{
				Name:   rec.ProjectID + ":" + rec.TargetRef,
				Digest: map[string]string{"sha256": mustSHA256(recCanon)},
			}},
			PredicateType: oath.PredicateTypeAdmission,
			Predicate:     recCanon,
		}
		admEnv, err := receipt.SignStatement(admStmt, oath.SSHSIGNamespaceAdmission, "", priv)
		must(err)
		admJSON, err := json.Marshal(admEnv)
		must(err)

		outObj := oath.VerifierOutcome{
			SchemaVersion:            oath.SchemaVersionVerifierOutcome,
			ProjectID:                "proj/oath",
			SubjectKind:              oath.SubjectKindImplementation,
			ManifestDigest:           strings.Repeat("1", 64),
			Purpose:                  "ci-unit",
			Group:                    "default",
			ObligationRevision:       "rev-1",
			DependencyManifestDigest: strings.Repeat("2", 64),
			PolicyDigest:             strings.Repeat("3", 64),
			SpecIdentity:             strings.Repeat("4", 64),
			TrustEpoch:               2,
			Salt:                     "go-salt",
			ObservableInputsDigest:   strings.Repeat("5", 64),
			RunID:                    "run-1",
			ShardID:                  "shard-0",
			VerifierID:               "gotest",
			VerifierBinaryDigest:     strings.Repeat("6", 64),
			CheckerID:                "go-1.27",
			CheckerDigest:            strings.Repeat("7", 64),
			InvocationDigest:         strings.Repeat("8", 64),
			EnvironmentDigest:        strings.Repeat("9", 64),
			Platform:                 "linux/amd64",
			Profile:                  "go-default",
			ActualIsolationTier:      oath.Tier2,
			ActualIsolationProps:     oath.IsolationProperties{EphemeralSandbox: true},
			TrustDomain:              "ci",
			EvidenceKind:             "go_test_json",
			OracleIndependence:       "protected_blackbox",
			IndependentObserver:      true,
			Complete:                 true,
			Bounds:                   10,
			ReplayStatus:             "not_applicable",
			DomainVerdict:            oath.VerdictPass,
			ExecutionError:           oath.NullExecutionError(),
			Implementation: &oath.ImplOutcomePayload{
				ProducingCommit: strings.Repeat("a", 40),
				CandidateTree:   strings.Repeat("b", 40),
				SourceManifest: oath.SourceManifest{
					SchemaVersion: oath.SchemaVersionSourceManifest,
					TreeOID:       strings.Repeat("b", 40),
					Entries:       []oath.SourceManifestEntry{},
					Digest:        strings.Repeat("1", 64),
				},
				TestedObjectDigest:    strings.Repeat("c", 64),
				EffectiveConfigDigest: strings.Repeat("d", 64),
				ExpectedScope:         []string{"TestA"},
				ObservedCases:         []oath.ObservedCase{},
			},
		}
		outJSON, err := json.Marshal(outObj)
		must(err)
		_ = pub

		b := InteropBundle{
			GoSeedHex:          seedHex,
			GoPubLine:          pubLine,
			GoAllowedSigners:   allowedLine,
			GoMsgB64:           base64.StdEncoding.EncodeToString(msg),
			GoSSHSIGPemB64:     base64.StdEncoding.EncodeToString(sigPEM),
			GoDSSEEnvJSON:      string(dsseJSON),
			GoAdmissionEnvJSON: string(admJSON),
			GoOutcomeJSON:      string(outJSON),
		}
		raw, err := json.Marshal(b)
		must(err)
		must(os.WriteFile(path, raw, 0o600))

	case "verify":
		raw, err := os.ReadFile(path)
		must(err)
		var b InteropBundle
		must(json.Unmarshal(raw, &b))

		rsPub, _, err := receipt.ParseOpenSSHPublicKey(b.RsPubLine)
		must(err)
		rsMsg, err := base64.StdEncoding.DecodeString(b.RsMsgB64)
		must(err)
		rsSigPEM, err := base64.StdEncoding.DecodeString(b.RsSSHSIGPemB64)
		must(err)
		must(receipt.VerifySSHSIG(rsSigPEM, rsPub, oath.SSHSIGNamespaceVerifier, rsMsg))

		// Verify Rust SSHSIG is byte-for-byte identical to Go SignSSHSIG for the same seed & msg.
		rsSeed, err := hex.DecodeString(b.RsSeedHex)
		must(err)
		rsPriv := ed25519.NewKeyFromSeed(rsSeed)
		reSigned, err := receipt.SignSSHSIG(rsPriv, oath.SSHSIGNamespaceVerifier, rsMsg)
		must(err)
		if string(reSigned) != string(rsSigPEM) {
			fmt.Fprintf(os.Stderr, "SSHSIG PEM not byte-identical:\nGO:\n%s\nRUST:\n%s\n", string(reSigned), string(rsSigPEM))
			os.Exit(2)
		}

		// Verify Rust allowed_signers and DSSE envelope in Go.
		allowed, err := receipt.ParseAllowedSigners([]byte(b.RsAllowedSigners))
		must(err)
		var dsseEnv oath.DSSEEnvelope
		must(receipt.DecodeStrictJSON([]byte(b.RsDSSEEnvJSON), &dsseEnv))
		stmt, signer, err := receipt.VerifyEnvelope(&dsseEnv, oath.SSHSIGNamespaceVerifier, allowed, []string{"verifier"})
		must(err)
		if stmt.PredicateType != oath.PredicateTypeVerifierOutcome || signer.Principal != "rs-verifier@ci" {
			fmt.Fprintf(os.Stderr, "unexpected DSSE verification result: %+v %+v\n", stmt, signer)
			os.Exit(3)
		}

		// Verify Rust AdmissionReceipt DSSE envelope in Go.
		var admEnv oath.DSSEEnvelope
		must(receipt.DecodeStrictJSON([]byte(b.RsAdmissionEnvJSON), &admEnv))
		admStmt, admSigner, err := receipt.VerifyEnvelope(&admEnv, oath.SSHSIGNamespaceAdmission, allowed, []string{"publisher"})
		must(err)
		if admSigner.Role != "publisher" {
			fmt.Fprintf(os.Stderr, "unexpected admission signer role: %+v\n", admSigner)
			os.Exit(4)
		}
		_, err = receipt.ValidateAdmissionReceipt(admStmt.Predicate)
		must(err)
	default:
		os.Exit(99)
	}
}

func mustSHA256(data []byte) string {
	d, err := receipt.SHA256Canonical(json.RawMessage(data))
	must(err)
	return d
}
"#;
    fs::write(dir.join("main.go"), main_go).unwrap();
}

#[test]
fn test_go_rust_sshsig_dsse_and_receipt_cross_verify() {
    if Command::new("go").arg("version").output().is_err() {
        eprintln!("go not installed; skipping Go<->Rust interop test");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let go_dir = tmp.path().join("go_interop");
    setup_temp_go_module(&go_dir);
    let bundle_path = tmp.path().join("bundle.json");

    // Step 1: Go generates SSHSIG, DSSE, AdmissionReceipt envelope, and VerifierOutcome.
    let gen_out = Command::new("go")
        .current_dir(&go_dir)
        .args(["run", "main.go", "gen"])
        .arg(&bundle_path)
        .output()
        .unwrap();
    assert!(
        gen_out.status.success(),
        "go gen failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&gen_out.stdout),
        String::from_utf8_lossy(&gen_out.stderr)
    );

    let mut bundle: InteropBundle =
        serde_json::from_slice(&fs::read(&bundle_path).unwrap()).unwrap();

    // Step 2: Rust parses Go's allowed_signers and verifies Go's SSHSIG + byte-identical re-sign!
    let go_allowed = parse_allowed_signers(bundle.go_allowed_signers.as_bytes()).unwrap();
    let go_msg = BASE64_STD.decode(&bundle.go_msg_b64).unwrap();
    let go_sig_pem = BASE64_STD.decode(&bundle.go_sshsig_pem_b64).unwrap();
    let (go_pub, _) = oath_evidence::parse_openssh_public_key(&bundle.go_pub_line).unwrap();
    verify_sshsig(&go_sig_pem, &go_pub, SSHSIG_NAMESPACE_VERIFIER, &go_msg).unwrap();

    let go_seed: [u8; 32] = hex::decode(&bundle.go_seed_hex).unwrap().try_into().unwrap();
    let go_priv = SigningKey::from_bytes(&go_seed);
    let rust_resig = sign_sshsig(&go_priv, SSHSIG_NAMESPACE_VERIFIER, &go_msg).unwrap();
    assert_eq!(
        rust_resig, go_sig_pem,
        "Rust SSHSIG PEM must be byte-for-byte identical to Go SignSSHSIG"
    );

    // Step 3: Rust verifies Go's DSSE envelope and AdmissionReceipt envelope!
    let go_dsse: DSSEEnvelope =
        oath_evidence::decode_strict_json(bundle.go_dsse_env_json.as_bytes()).unwrap();
    let (go_stmt, go_signer) =
        verify_envelope(&go_dsse, SSHSIG_NAMESPACE_VERIFIER, &go_allowed, &["publisher"]).unwrap();
    assert_eq!(go_stmt.predicate_type, PREDICATE_TYPE_VERIFIER_OUTCOME);
    assert_eq!(go_signer.principal, "go-verifier@ci");

    let go_adm_env: DSSEEnvelope =
        oath_evidence::decode_strict_json(bundle.go_admission_env_json.as_bytes()).unwrap();
    let (go_adm_rec, _) = verify_admission_receipt_envelope(&go_adm_env, &go_allowed).unwrap();
    assert_eq!(go_adm_rec.project_id, "proj/oath");
    validate_verifier_outcome(bundle.go_outcome_json.as_bytes(), "go-salt", &"5".repeat(64))
        .unwrap();

    // Step 4: Rust generates SSHSIG, allowed_signers, DSSE envelope, and AdmissionReceipt envelope for Go to verify!
    let (_, rs_priv, rs_pub_line) = generate_ed25519_keypair();
    let rs_msg = b"rust-to-go-sshsig-interop\n\x01\x02\xfe\xff";
    let rs_sig_pem = sign_sshsig(&rs_priv, SSHSIG_NAMESPACE_VERIFIER, rs_msg).unwrap();

    let rs_allowed_entries = parse_allowed_signers(
        format!(
            "rs-verifier@ci role=verifier,namespaces=\"oath-verifier-v1\" {rs_pub_line}\n\
             rs-pub@ci role=publisher,namespaces=\"oath-admission-v1\" {rs_pub_line}\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let rs_allowed_formatted =
        String::from_utf8(format_allowed_signers_lines(&rs_allowed_entries)).unwrap();

    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_string(), "b".repeat(64));
    let rs_stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "manifest.json".to_string(),
            digest,
        }],
        predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
        predicate: RawValue::from_string(r#"{"z":9,"a":{"k":"v"}}"#.to_string()).unwrap(),
    };
    let rs_dsse = sign_statement(&rs_stmt, SSHSIG_NAMESPACE_VERIFIER, "", &rs_priv).unwrap();

    let inv = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: "go-default".to_string(),
        platform: "linux/amd64".to_string(),
        cases: vec![InventoryCase {
            id: "TestRS".to_string(),
            suite: "pkg".to_string(),
            leaf: "TestRS".to_string(),
            purpose: "ci".to_string(),
            profile: "go-default".to_string(),
            ..Default::default()
        }],
    };
    let rs_rec = AdmissionReceipt {
        schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
        project_id: "proj/oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        base_commit: "1".repeat(40),
        candidate_commit: "2".repeat(40),
        candidate_tree: "3".repeat(40),
        source_manifest_digest: "4".repeat(64),
        view: AuthoritativeView {
            mode: "git_only".to_string(),
            base_commit: "1".repeat(40),
            view_digest: "5".repeat(64),
            ..Default::default()
        },
        active_policy_digest: "6".repeat(64),
        proposed_policy_digest: "6".repeat(64),
        expected_spec_digest: "7".repeat(64),
        actual_spec_digest: "7".repeat(64),
        spec_lineage_digest: String::new(),
        trust_epoch: Counter(1),
        required_signers: None,
        assignment_snapshot: Default::default(),
        required_profiles: Some(vec!["go-default".to_string()]),
        required_verifiers: Some(vec!["gotest".to_string()]),
        expected_inventory: inv.clone(),
        observed_cases: Some(vec![ObservedCase {
            id: "TestRS".to_string(),
            package: String::new(),
            test: String::new(),
            leaf: String::new(),
            purpose: String::new(),
            status: CaseOutcomeStatus::Pass,
            duration_ms: Counter(0),
            terminal_count: Counter(1),
            platform: String::new(),
            independent: false,
            event_id: String::new(),
            diagnostic: String::new(),
        }]),
        next_inventory: inv,
        sealed_group_ids: Some(vec!["default".to_string()]),
        sealed_run_ids: Some(vec!["run-rs".to_string()]),
        design_evidence_digests: None,
        impl_evidence_digests: Some(vec!["8".repeat(64)]),
        approval_refs: None,
        waiver_refs: None,
        revocation_check_digest: String::new(),
        expires_at: None,
        status: GateStatus::Eligible,
        issued_at: chrono::Utc::now(),
    };
    let rs_adm_env = sign_admission_receipt_envelope(&rs_rec, "", &rs_priv).unwrap();
    assert_eq!(
        rs_adm_env.payload_type,
        "application/vnd.in-toto+json"
    );
    assert_eq!(
        validate_admission_receipt(&serde_json::to_vec(&rs_rec).unwrap())
            .unwrap()
            .project_id,
        "proj/oath"
    );
    let _ = PREDICATE_TYPE_ADMISSION;

    bundle.rs_seed_hex = hex::encode(rs_priv.to_bytes());
    bundle.rs_pub_line = rs_pub_line;
    bundle.rs_allowed_signers = rs_allowed_formatted;
    bundle.rs_msg_b64 = BASE64_STD.encode(rs_msg);
    bundle.rs_sshsig_pem_b64 = BASE64_STD.encode(&rs_sig_pem);
    bundle.rs_dsse_env_json = serde_json::to_string(&rs_dsse).unwrap();
    bundle.rs_admission_env_json = serde_json::to_string(&rs_adm_env).unwrap();
    fs::write(&bundle_path, serde_json::to_vec(&bundle).unwrap()).unwrap();

    // Step 5: Go verifies Rust's SSHSIG (including byte-for-byte identity), allowed_signers, DSSE, and AdmissionReceipt!
    let ver_out = Command::new("go")
        .current_dir(&go_dir)
        .args(["run", "main.go", "verify"])
        .arg(&bundle_path)
        .output()
        .unwrap();
    assert!(
        ver_out.status.success(),
        "go verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ver_out.stdout),
        String::from_utf8_lossy(&ver_out.stderr)
    );
}
