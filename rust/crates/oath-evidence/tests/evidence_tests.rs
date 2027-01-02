#![recursion_limit = "256"]

#[cfg(feature = "signing")]
use base64::engine::general_purpose::STANDARD as BASE64_STD;
#[cfg(feature = "signing")]
use base64::Engine;
use chrono::{DateTime, Duration, TimeZone, Utc};
#[cfg(feature = "signing")]
use ed25519_dalek::pkcs8::EncodePrivateKey;
#[cfg(feature = "signing")]
use oath_core::{
    DSSEEnvelope, DSSESignature, InTotoStatement, InTotoSubject, DSSE_PAYLOAD_TYPE_IN_TOTO,
    IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_ADMISSION, PREDICATE_TYPE_VERIFIER_OUTCOME,
    PREDICATE_TYPE_WAIVER, SSHSIG_NAMESPACE_ADMISSION, SSHSIG_NAMESPACE_VERIFIER,
    SSHSIG_NAMESPACE_WAIVER,
};
use oath_core::{
    AdmissionReceipt, AuthoritativeView, CaseOutcomeStatus, Counter, DesignOutcomePayload,
    DiagnosticFinding, DomainVerdict, GateEvaluation, GateStatus, Inventory, InventoryCase,
    IsolationProperties, IsolationTier, NullableError, ObservedCase, OpenDecision, OpenObligation,
    Policy, SignerIdentity, SubjectKind, VerifierOutcome, Waiver, MAX_PEER_WITNESS_BYTES,
    REASON_BUILD_FAILED, REASON_CONTROL_CHANGE_UNAPPROVED, REASON_DUPLICATE_JSON_KEY,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_HARD_FLOOR_VIOLATION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_MISSING_EXECUTION_ERROR_FIELD,
    REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_POLICY_VIOLATION,
    REASON_PROHIBITED_CONTROL_MUTATION, REASON_REQUIRED_CASE_FAILED, REASON_SALT_MISMATCH,
    REASON_SPEC_MISMATCH, REASON_SUBJECT_KIND_MISMATCH, REASON_WAIVER_EXPIRED,
    REASON_WAIVER_INVALID, SCHEMA_VERSION_ADMISSION, SCHEMA_VERSION_GATE_EVALUATION,
    SCHEMA_VERSION_SOURCE_MANIFEST, SCHEMA_VERSION_VERIFIER_OUTCOME, SCHEMA_VERSION_WAIVER,
};
use oath_evidence::jcs::sha256_hex;
#[cfg(feature = "signing")]
use oath_evidence::{
    add_statement_signature, dsse_pae, format_allowed_signers_lines, generate_ed25519_keypair,
    load_ed25519_private_key, parse_allowed_signers, parse_openssh_public_key,
    sign_admission_receipt_envelope, sign_sshsig, sign_statement,
    verify_admission_receipt_envelope, verify_envelope, verify_envelope_quorum, verify_sshsig,
};
use oath_evidence::{
    audit_id_from_digest, build_audit_record, read_audit_record, read_private_json_file,
    sanitize_gate_evaluation, sanitize_peer_finding, validate_admission_receipt,
    validate_audit_dir_path, validate_gate_evaluation, validate_verifier_outcome, validate_waiver,
    validate_waiver_crypto_context, write_audit_entry, write_private_json_file,
    DEFAULT_AUDIT_RETENTION, DEFAULT_MAX_AUDIT_BYTES,
};
#[cfg(feature = "signing")]
use serde_json::value::RawValue;
use serde_json::{json, Value};
#[cfg(feature = "signing")]
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
#[cfg(feature = "signing")]
use std::process::Command;

fn assert_reason_code<T: std::fmt::Debug>(
    res: Result<T, oath_core::OathError>,
    want_reason: &str,
) {
    match res {
        Ok(v) => panic!("expected error with reason {want_reason:?}, got Ok({v:?})"),
        Err(oath_core::OathError::Gate { reason_code, .. }) => {
            assert_eq!(reason_code, want_reason, "unexpected reason_code");
        }
        Err(other) => panic!("expected Gate error {want_reason:?}, got {other:?}"),
    }
}

#[cfg(feature = "signing")]
fn test_subject_digest() -> String {
    "a".repeat(64)
}

#[cfg(feature = "signing")]
fn test_statement(pred_type: &str, pred_json: &str) -> InTotoStatement {
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_string(), test_subject_digest());
    InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: "manifest.json".to_string(),
            digest,
        }],
        predicate_type: pred_type.to_string(),
        predicate: RawValue::from_string(pred_json.to_string()).unwrap(),
    }
}

fn base_impl_outcome_value() -> Value {
    json!({
        "schema_version": SCHEMA_VERSION_VERIFIER_OUTCOME,
        "project_id": "proj/oath",
        "subject_kind": "implementation",
        "manifest_digest": "1".repeat(64),
        "purpose": "ci-unit",
        "group": "default",
        "obligation_revision": "rev-1",
        "dependency_manifest_digest": "2".repeat(64),
        "policy_digest": "3".repeat(64),
        "spec_identity": "4".repeat(64),
        "trust_epoch": "1",
        "salt": "salt-v1",
        "observable_inputs_digest": "5".repeat(64),
        "run_id": "run-1",
        "shard_id": "shard-0",
        "verifier_id": "gotest",
        "verifier_binary_digest": "6".repeat(64),
        "checker_id": "go-1.27",
        "checker_digest": "7".repeat(64),
        "invocation_digest": "8".repeat(64),
        "environment_digest": "9".repeat(64),
        "platform": "linux/amd64",
        "profile": "go-default",
        "actual_isolation_tier": 2,
        "actual_isolation_props": {"ephemeral_sandbox": true},
        "trust_domain": "ci-protected",
        "evidence_kind": "go_test_json",
        "oracle_independence": "protected_blackbox",
        "independent_observer": true,
        "complete": true,
        "bounds": "0",
        "replay_status": "not_applicable",
        "domain_verdict": "pass",
        "execution_error": null,
        "implementation": {
            "producing_commit": "a".repeat(40),
            "candidate_tree": "b".repeat(40),
            "source_manifest": {
                "schema_version": SCHEMA_VERSION_SOURCE_MANIFEST,
                "tree_oid": "b".repeat(40),
                "entries": [],
                "digest": "1".repeat(64)
            },
            "tested_object_digest": "c".repeat(64),
            "effective_config_digest": "d".repeat(64),
            "expected_scope": ["TestA"],
            "observed_cases": []
        }
    })
}

fn base_design_outcome_value() -> Value {
    let mut v = base_impl_outcome_value();
    let obj = v.as_object_mut().unwrap();
    obj.remove("implementation");
    obj.insert("subject_kind".to_string(), json!("design"));
    obj.insert(
        "design".to_string(),
        json!({
            "statement_id": "stmt-1",
            "target_digest": "e".repeat(64),
            "domain_digest": "f".repeat(64),
            "transitive_deps": ["dep-1"],
            "qualification_digest": "0".repeat(64)
        }),
    );
    v
}

#[cfg(feature = "signing")]
#[test]
fn test_sshsig_roundtrip_and_negative_cases() {
    let (pub_key, priv_key, pub_line) = generate_ed25519_keypair();
    let (parsed_pub, key_id) = parse_openssh_public_key(&pub_line).unwrap();
    assert_eq!(pub_key.as_bytes(), parsed_pub.as_bytes());
    assert_eq!(key_id.len(), 64);

    let msg = b"DSSEv1 27 application/vnd.in-toto+json 2 {}";
    let sig_pem = sign_sshsig(&priv_key, SSHSIG_NAMESPACE_VERIFIER, msg).unwrap();
    verify_sshsig(&sig_pem, &pub_key, SSHSIG_NAMESPACE_VERIFIER, msg).unwrap();

    // Wrong namespace.
    assert!(verify_sshsig(&sig_pem, &pub_key, SSHSIG_NAMESPACE_ADMISSION, msg).is_err());

    // Tampered message.
    let mut tampered = msg.to_vec();
    tampered.push(b'!');
    assert!(verify_sshsig(&sig_pem, &pub_key, SSHSIG_NAMESPACE_VERIFIER, &tampered).is_err());

    // Wrong public key.
    let (other_pub, _, _) = generate_ed25519_keypair();
    assert!(verify_sshsig(&sig_pem, &other_pub, SSHSIG_NAMESPACE_VERIFIER, msg).is_err());

    // Trailing PEM garbage.
    let mut with_junk = sig_pem.clone();
    with_junk.extend_from_slice(b"junk");
    assert!(verify_sshsig(&with_junk, &pub_key, SSHSIG_NAMESPACE_VERIFIER, msg).is_err());

    // Wrong PEM block type.
    let bad_pem = String::from_utf8(sig_pem.clone())
        .unwrap()
        .replace("SSH SIGNATURE", "WRONG TYPE");
    assert!(verify_sshsig(
        bad_pem.as_bytes(),
        &pub_key,
        SSHSIG_NAMESPACE_VERIFIER,
        msg
    )
    .is_err());

    // PEM header injection must fail.
    let with_hdr = String::from_utf8(sig_pem)
        .unwrap()
        .replace(
            "-----BEGIN SSH SIGNATURE-----\n",
            "-----BEGIN SSH SIGNATURE-----\nProc-Type: 4,ENCRYPTED\n",
        );
    assert!(verify_sshsig(
        with_hdr.as_bytes(),
        &pub_key,
        SSHSIG_NAMESPACE_VERIFIER,
        msg
    )
    .is_err());

    // Empty namespace.
    assert!(sign_sshsig(&priv_key, "", msg).is_err());
}

#[cfg(feature = "signing")]
#[test]
fn test_load_ed25519_private_key_security_p2_01() {
    let tmp = tempfile::tempdir().unwrap();
    let (pub_key, priv_key, _) = generate_ed25519_keypair();

    // 1. PKCS#8 PEM with 0600 works.
    let pem_doc = priv_key
        .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .unwrap();
    let pem_path = tmp.path().join("id.pem");
    fs::write(&pem_path, pem_doc.as_bytes()).unwrap();
    fs::set_permissions(&pem_path, fs::Permissions::from_mode(0o600)).unwrap();
    let loaded = load_ed25519_private_key(&pem_path).unwrap();
    assert_eq!(loaded.verifying_key().as_bytes(), pub_key.as_bytes());

    // 2. 32-byte seed hex with 0400 works.
    let seed_path = tmp.path().join("seed.hex");
    fs::write(&seed_path, hex::encode(priv_key.to_bytes())).unwrap();
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o400)).unwrap();
    let loaded_seed = load_ed25519_private_key(&seed_path).unwrap();
    assert_eq!(loaded_seed.verifying_key().as_bytes(), pub_key.as_bytes());

    // 3. 64-byte Go keypair hex works; corrupted public half fails.
    let mut full = Vec::with_capacity(64);
    full.extend_from_slice(&priv_key.to_bytes());
    full.extend_from_slice(pub_key.as_bytes());
    let full_path = tmp.path().join("full.hex");
    fs::write(&full_path, hex::encode(&full)).unwrap();
    fs::set_permissions(&full_path, fs::Permissions::from_mode(0o600)).unwrap();
    let loaded_full = load_ed25519_private_key(&full_path).unwrap();
    assert_eq!(loaded_full.verifying_key().as_bytes(), pub_key.as_bytes());

    full[63] ^= 0xff;
    let bad_full_path = tmp.path().join("bad_full.hex");
    fs::write(&bad_full_path, hex::encode(&full)).unwrap();
    fs::set_permissions(&bad_full_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_reason_code(
        load_ed25519_private_key(&bad_full_path),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // 4. Raw hex key string (non-existent path) rejected.
    assert_reason_code(
        load_ed25519_private_key(hex::encode(priv_key.to_bytes())),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // 5. Permissive 0644 mode rejected.
    let perm_path = tmp.path().join("perm.hex");
    fs::write(&perm_path, hex::encode(priv_key.to_bytes())).unwrap();
    fs::set_permissions(&perm_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_reason_code(
        load_ed25519_private_key(&perm_path),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // 6. Symlink rejected.
    let sym_path = tmp.path().join("sym.pem");
    std::os::unix::fs::symlink(&pem_path, &sym_path).unwrap();
    assert_reason_code(
        load_ed25519_private_key(&sym_path),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );
}

#[cfg(feature = "signing")]
#[test]
fn test_parse_and_format_allowed_signers() {
    let (_, _, pub1) = generate_ed25519_keypair();
    let (_, _, pub2) = generate_ed25519_keypair();
    let (_, _, pub3) = generate_ed25519_keypair();

    let raw = [
        "# comment line",
        "",
        &format!("alice@example.com,role=maintainer {pub1} alice"),
        &format!("verifier@ci namespaces=\"oath-verifier-v1,oath-admission-v1\",role=\"verifier\" {pub2}"),
        &format!("old@example.com,role=maintainer revoked {pub3} compromised"),
    ]
    .join("\n");

    let signers = parse_allowed_signers(raw.as_bytes()).unwrap();
    assert_eq!(signers.len(), 3);
    assert_eq!(signers[0].principal, "alice@example.com");
    assert_eq!(signers[0].role, "maintainer");
    assert!(!signers[0].revoked);
    assert_eq!(signers[1].principal, "verifier@ci");
    assert_eq!(signers[1].role, "verifier");
    assert_eq!(
        signers[1].namespaces,
        vec!["oath-verifier-v1", "oath-admission-v1"]
    );
    assert_eq!(signers[2].principal, "old@example.com");
    assert!(signers[2].revoked);

    // Format -> re-parse roundtrip preserves options.
    let formatted = format_allowed_signers_lines(&signers);
    let reparsed = parse_allowed_signers(&formatted).unwrap();
    assert_eq!(reparsed, signers);

    // Non-ed25519 key rejected.
    let bad_rsa = format!(
        "bob@example.com ssh-rsa {}",
        BASE64_STD.encode(b"not-ed25519")
    );
    assert!(parse_allowed_signers(bad_rsa.as_bytes()).is_err());

    // Malformed line rejected.
    assert!(parse_allowed_signers(b"onlyonefield").is_err());

    // Wildcard namespace rejected.
    let wild_ns = format!("bob@example.com namespaces=\"*\" {pub1}");
    assert!(parse_allowed_signers(wild_ns.as_bytes()).is_err());
}

#[cfg(feature = "signing")]
#[test]
fn test_sshsig_interop_with_openssh_keygen() {
    if Command::new("ssh-keygen").arg("-?").output().is_err() {
        eprintln!("ssh-keygen not installed; skipping OpenSSH interop test");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let key_path = tmp.path().join("id_ed25519");
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .output()
        .unwrap();
    assert!(out.status.success(), "ssh-keygen failed: {:?}", out);

    let pub_bytes = fs::read_to_string(tmp.path().join("id_ed25519.pub")).unwrap();
    let (pub_key, _) = parse_openssh_public_key(&pub_bytes).unwrap();

    let msg = b"DSSEv1 27 application/vnd.in-toto+json 42 {\"_type\":\"https://in-toto.io/Statement/v1\"}";
    let msg_path = tmp.path().join("payload.bin");
    fs::write(&msg_path, msg).unwrap();

    // Direction 1: real ssh-keygen -Y sign -> Rust verify_sshsig.
    let sign_out = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(&key_path)
        .args(["-n", SSHSIG_NAMESPACE_VERIFIER])
        .arg(&msg_path)
        .output()
        .unwrap();
    assert!(sign_out.status.success(), "sign failed: {:?}", sign_out);
    let real_sig = fs::read(tmp.path().join("payload.bin.sig")).unwrap();
    verify_sshsig(&real_sig, &pub_key, SSHSIG_NAMESPACE_VERIFIER, msg).unwrap();
    assert!(verify_sshsig(&real_sig, &pub_key, SSHSIG_NAMESPACE_ADMISSION, msg).is_err());

    // Direction 2: Rust sign_sshsig -> real ssh-keygen -Y verify.
    let (rs_pub, rs_priv, rs_pub_line) = generate_ed25519_keypair();
    let rs_sig = sign_sshsig(&rs_priv, SSHSIG_NAMESPACE_ADMISSION, msg).unwrap();
    let rs_sig_path = tmp.path().join("rust.sig");
    fs::write(&rs_sig_path, &rs_sig).unwrap();
    let allowed_path = tmp.path().join("rust_allowed_signers");
    fs::write(&allowed_path, format!("rs-signer@oath.dev {rs_pub_line}\n")).unwrap();

    let mut verify_child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(&allowed_path)
        .args(["-I", "rs-signer@oath.dev", "-n", SSHSIG_NAMESPACE_ADMISSION, "-s"])
        .arg(&rs_sig_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    verify_child.stdin.as_mut().unwrap().write_all(msg).unwrap();
    let verify_out = verify_child.wait_with_output().unwrap();
    assert!(
        verify_out.status.success(),
        "ssh-keygen rejected Rust SSHSIG: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Wrong namespace rejected by ssh-keygen.
    let mut bad_child = Command::new("ssh-keygen")
        .args(["-Y", "verify", "-f"])
        .arg(&allowed_path)
        .args(["-I", "rs-signer@oath.dev", "-n", SSHSIG_NAMESPACE_VERIFIER, "-s"])
        .arg(&rs_sig_path)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    bad_child.stdin.as_mut().unwrap().write_all(msg).unwrap();
    let bad_out = bad_child.wait_with_output().unwrap();
    assert!(!bad_out.status.success());

    // Self-check.
    verify_sshsig(&rs_sig, &rs_pub, SSHSIG_NAMESPACE_ADMISSION, msg).unwrap();
}

#[cfg(feature = "signing")]
#[test]
fn test_dsse_sign_and_verify_envelope() {
    let (_, priv_verifier, pub_verifier) = generate_ed25519_keypair();
    let (_, priv_maint, pub_maint) = generate_ed25519_keypair();
    let (_, priv_revoked, pub_revoked) = generate_ed25519_keypair();

    let allowed_raw = [
        format!("verifier@ci,role=verifier {pub_verifier}"),
        format!("alice@example.com,role=maintainer {pub_maint}"),
        format!("old@example.com,role=maintainer revoked {pub_revoked}"),
    ]
    .join("\n");
    let allowed = parse_allowed_signers(allowed_raw.as_bytes()).unwrap();

    let stmt = test_statement(PREDICATE_TYPE_VERIFIER_OUTCOME, r#"{"b":2,"a":1}"#);
    let env = sign_statement(&stmt, SSHSIG_NAMESPACE_VERIFIER, "", &priv_verifier).unwrap();

    let (got_stmt, got_signer) =
        verify_envelope(&env, SSHSIG_NAMESPACE_VERIFIER, &allowed, &["verifier"]).unwrap();
    assert_eq!(got_stmt.predicate_type, PREDICATE_TYPE_VERIFIER_OUTCOME);
    assert_eq!(got_signer.principal, "verifier@ci");
    assert_eq!(got_signer.role, "verifier");

    // Verifier key cannot satisfy maintainer role.
    assert_reason_code(
        verify_envelope(&env, SSHSIG_NAMESPACE_VERIFIER, &allowed, &["maintainer"]),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Wrong payloadType rejected (R46).
    let mut bad_type = env.clone();
    bad_type.payload_type = "application/json".to_string();
    assert_reason_code(
        verify_envelope(&bad_type, SSHSIG_NAMESPACE_VERIFIER, &allowed, &["verifier"]),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Wrong namespace rejected.
    assert_reason_code(
        verify_envelope(&env, SSHSIG_NAMESPACE_ADMISSION, &allowed, &["verifier"]),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Revoked signer rejected.
    let revoked_env = sign_statement(&stmt, SSHSIG_NAMESPACE_VERIFIER, "", &priv_revoked).unwrap();
    assert_reason_code(
        verify_envelope(
            &revoked_env,
            SSHSIG_NAMESPACE_VERIFIER,
            &allowed,
            &["maintainer"],
        ),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Duplicate JSON key inside signed payload rejected BEFORE decoding (R46).
    let dup_payload = format!(
        r#"{{"_type":"{IN_TOTO_STATEMENT_TYPE_V1}","subject":[{{"name":"m","digest":{{"sha256":"{}"}}}}],"predicateType":"{PREDICATE_TYPE_VERIFIER_OUTCOME}","predicate":{{"x":1,"x":2}}}}"#,
        test_subject_digest()
    );
    let dup_pae = dsse_pae(DSSE_PAYLOAD_TYPE_IN_TOTO, dup_payload.as_bytes());
    let dup_sig = sign_sshsig(&priv_verifier, SSHSIG_NAMESPACE_VERIFIER, &dup_pae).unwrap();
    let dup_env = DSSEEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: BASE64_STD.encode(dup_payload.as_bytes()),
        signatures: vec![DSSESignature {
            keyid: String::new(),
            sig: BASE64_STD.encode(&dup_sig),
        }],
    };
    assert_reason_code(
        verify_envelope(&dup_env, SSHSIG_NAMESPACE_VERIFIER, &allowed, &["verifier"]),
        REASON_DUPLICATE_JSON_KEY,
    );

    // Legacy v1.1 predicateType rejected.
    let legacy_payload = format!(
        r#"{{"_type":"{IN_TOTO_STATEMENT_TYPE_V1}","subject":[{{"name":"m","digest":{{"sha256":"{}"}}}}],"predicateType":"https://oath.dev/verifier/v1.1","predicate":{{}}}}"#,
        test_subject_digest()
    );
    let legacy_pae = dsse_pae(DSSE_PAYLOAD_TYPE_IN_TOTO, legacy_payload.as_bytes());
    let legacy_sig = sign_sshsig(&priv_verifier, SSHSIG_NAMESPACE_VERIFIER, &legacy_pae).unwrap();
    let legacy_env = DSSEEnvelope {
        payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
        payload: BASE64_STD.encode(legacy_payload.as_bytes()),
        signatures: vec![DSSESignature {
            keyid: String::new(),
            sig: BASE64_STD.encode(&legacy_sig),
        }],
    };
    assert_reason_code(
        verify_envelope(
            &legacy_env,
            SSHSIG_NAMESPACE_VERIFIER,
            &allowed,
            &["verifier"],
        ),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Maintainer key succeeds for waiver.
    let maint_stmt = test_statement(PREDICATE_TYPE_WAIVER, r#"{"waiver_id":"w1"}"#);
    let maint_env = sign_statement(&maint_stmt, SSHSIG_NAMESPACE_WAIVER, "", &priv_maint).unwrap();
    let (_, got_maint) =
        verify_envelope(&maint_env, SSHSIG_NAMESPACE_WAIVER, &allowed, &["maintainer"]).unwrap();
    assert_eq!(got_maint.role, "maintainer");

    // Invalid subject digest rejected.
    let mut bad_subj = test_statement(PREDICATE_TYPE_VERIFIER_OUTCOME, "{}");
    bad_subj.subject[0]
        .digest
        .insert("sha256".to_string(), "not-hex".to_string());
    assert!(sign_statement(&bad_subj, SSHSIG_NAMESPACE_VERIFIER, "", &priv_verifier).is_err());
}

#[test]
fn test_validate_verifier_outcome() {
    let obs = "5".repeat(64);
    let valid_bytes = serde_json::to_vec(&base_impl_outcome_value()).unwrap();
    let impl_out = validate_verifier_outcome(&valid_bytes, "salt-v1", &obs).unwrap();
    assert!(impl_out.execution_error.is_explicit_null());

    // Valid design outcome.
    let design_bytes = serde_json::to_vec(&base_design_outcome_value()).unwrap();
    validate_verifier_outcome(&design_bytes, "salt-v1", &obs).unwrap();

    // Failing outcome is valid schema.
    let mut fail_val = base_impl_outcome_value();
    fail_val["domain_verdict"] = json!("fail");
    fail_val["execution_error"] = json!("assertion_failed");
    validate_verifier_outcome(&serde_json::to_vec(&fail_val).unwrap(), "salt-v1", &obs).unwrap();

    // Missing execution_error MUST be rejected (absent != null, R36/R46).
    let mut missing_err = base_impl_outcome_value();
    missing_err.as_object_mut().unwrap().remove("execution_error");
    assert_reason_code(
        validate_verifier_outcome(&serde_json::to_vec(&missing_err).unwrap(), "salt-v1", &obs),
        REASON_MISSING_EXECUTION_ERROR_FIELD,
    );

    // Salt mismatch (R45).
    assert_reason_code(
        validate_verifier_outcome(&valid_bytes, "salt-v2", &obs),
        REASON_SALT_MISMATCH,
    );

    // Observable inputs mismatch (R45).
    assert_reason_code(
        validate_verifier_outcome(&valid_bytes, "salt-v1", &"9".repeat(64)),
        REASON_OBSERVABLE_INPUTS_MISMATCH,
    );

    // Design with implementation payload rejected.
    let mut mixed_design = base_design_outcome_value();
    mixed_design["implementation"] = base_impl_outcome_value()["implementation"].clone();
    assert_reason_code(
        validate_verifier_outcome(&serde_json::to_vec(&mixed_design).unwrap(), "salt-v1", &obs),
        REASON_SUBJECT_KIND_MISMATCH,
    );

    // Implementation missing producing_commit rejected.
    let mut no_commit = base_impl_outcome_value();
    no_commit["implementation"]["producing_commit"] = json!("");
    assert_reason_code(
        validate_verifier_outcome(&serde_json::to_vec(&no_commit).unwrap(), "salt-v1", &obs),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Unknown field rejected.
    let mut unk = base_impl_outcome_value();
    unk["bogus"] = json!(123);
    assert_reason_code(
        validate_verifier_outcome(&serde_json::to_vec(&unk).unwrap(), "salt-v1", &obs),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Duplicate JSON key rejected.
    assert_reason_code(
        validate_verifier_outcome(br#"{"salt":"salt-v1","salt":"salt-v1"}"#, "salt-v1", &obs),
        REASON_DUPLICATE_JSON_KEY,
    );
}

#[test]
fn test_validate_verifier_outcome_unknown_solver_cannot_pass() {
    let out = VerifierOutcome {
        schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
        project_id: "proj/oath".to_string(),
        subject_kind: SubjectKind::Design,
        manifest_digest: "a".repeat(64),
        purpose: "premise_sat".to_string(),
        group: "formal".to_string(),
        obligation_revision: "rev-1".to_string(),
        dependency_manifest_digest: "b".repeat(64),
        policy_digest: "c".repeat(64),
        spec_identity: "spec-v1".to_string(),
        trust_epoch: Counter(1),
        salt: "salt-1".to_string(),
        observable_inputs_digest: "d".repeat(64),
        run_id: "run-1".to_string(),
        shard_id: "0".to_string(),
        verifier_id: "formal-verifier".to_string(),
        verifier_binary_digest: "e".repeat(64),
        checker_id: "z3".to_string(),
        checker_digest: "f".repeat(64),
        invocation_digest: "1".repeat(64),
        environment_digest: "2".repeat(64),
        platform: "linux/amd64".to_string(),
        profile: "formal-design".to_string(),
        actual_isolation_tier: IsolationTier::Tier2,
        actual_isolation_props: IsolationProperties::default(),
        trust_domain: "verifier".to_string(),
        evidence_kind: "premise_sat".to_string(),
        coverage_mode: String::new(),
        toolchain_constraint: String::new(),
        proof_format: String::new(),
        oracle_independence: "protected_blackbox".to_string(),
        independent_observer: true,
        complete: true,
        bounds: Counter(1),
        seed: String::new(),
        replay_status: "replayed".to_string(),
        observed_assumptions: None,
        permitted_assumptions: None,
        observed_axioms: None,
        permitted_axioms: None,
        domain_verdict: DomainVerdict::Pass,
        execution_error: NullableError::null(),
        design: Some(DesignOutcomePayload {
            statement_id: "stmt-1".to_string(),
            target_digest: "3".repeat(64),
            domain_digest: "4".repeat(64),
            transitive_deps: None,
            qualification_digest: "5".repeat(64),
            proof_or_model_digest: String::new(),
            observed_solver_verdict: "unknown".to_string(),
        }),
        implementation: None,
    };
    assert_reason_code(
        validate_verifier_outcome(&serde_json::to_vec(&out).unwrap(), "salt-1", ""),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );
}

fn sample_admission_receipt() -> AdmissionReceipt {
    let spec_digest = "a".repeat(64);
    let inv = Inventory {
        schema_version: "oath.inventory/v1".to_string(),
        profile: "go-default".to_string(),
        platform: "linux/amd64".to_string(),
        cases: vec![InventoryCase {
            id: "TestA".to_string(),
            suite: "pkg".to_string(),
            leaf: "TestA".to_string(),
            purpose: "ci".to_string(),
            profile: "go-default".to_string(),
            ..Default::default()
        }],
    };
    AdmissionReceipt {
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
        expected_spec_digest: spec_digest.clone(),
        actual_spec_digest: spec_digest,
        spec_lineage_digest: String::new(),
        trust_epoch: Counter(1),
        required_signers: None,
        assignment_snapshot: Default::default(),
        required_profiles: Some(vec!["go-default".to_string()]),
        required_verifiers: Some(vec!["gotest".to_string()]),
        expected_inventory: inv.clone(),
        observed_cases: Some(vec![ObservedCase {
            id: "TestA".to_string(),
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
        sealed_run_ids: Some(vec!["run-1".to_string()]),
        design_evidence_digests: None,
        impl_evidence_digests: Some(vec!["7".repeat(64)]),
        approval_refs: None,
        waiver_refs: None,
        revocation_check_digest: String::new(),
        expires_at: None,
        status: GateStatus::Eligible,
        issued_at: Utc::now(),
    }
}

#[test]
fn test_validate_admission_receipt_gate_eval() {
    let rec = sample_admission_receipt();
    validate_admission_receipt(&serde_json::to_vec(&rec).unwrap()).unwrap();

    // Mismatched spec digest.
    let mut bad_spec = rec.clone();
    bad_spec.actual_spec_digest = "b".repeat(64);
    assert_reason_code(
        validate_admission_receipt(&serde_json::to_vec(&bad_spec).unwrap()),
        REASON_SPEC_MISMATCH,
    );

    // Missing sealed runs.
    let mut no_runs = rec.clone();
    no_runs.sealed_run_ids = None;
    assert_reason_code(
        validate_admission_receipt(&serde_json::to_vec(&no_runs).unwrap()),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Non-terminal status rejected.
    let mut bad_status = rec.clone();
    bad_status.status = GateStatus::ReviewRequired;
    assert_reason_code(
        validate_admission_receipt(&serde_json::to_vec(&bad_status).unwrap()),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // GateEvaluation validation.
    let ev = GateEvaluation {
        schema_version: SCHEMA_VERSION_GATE_EVALUATION.to_string(),
        eval_id: "eval-1".to_string(),
        project_id: "proj/oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        base_commit: "1".repeat(40),
        candidate_commit: "2".repeat(40),
        candidate_tree: "3".repeat(40),
        view: rec.view.clone(),
        status: GateStatus::ReviewRequired,
        reason_code: REASON_CONTROL_CHANGE_UNAPPROVED.to_string(),
        retryable: false,
        active_policy_digest: rec.active_policy_digest.clone(),
        expected_spec_digest: rec.expected_spec_digest.clone(),
        actual_spec_digest: rec.actual_spec_digest.clone(),
        existing_outcome_digests: None,
        open_obligations: None,
        open_decisions: None,
        findings: None,
        audit_record_digest: String::new(),
        evaluated_at: Utc::now(),
    };
    validate_gate_evaluation(&serde_json::to_vec(&ev).unwrap()).unwrap();
    let mut bad_ev = ev;
    bad_ev.status = GateStatus::Eligible;
    assert_reason_code(
        validate_gate_evaluation(&serde_json::to_vec(&bad_ev).unwrap()),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );
}

#[cfg(feature = "signing")]
#[test]
fn test_validate_admission_receipt_envelope_sign_and_verify() {
    let rec = sample_admission_receipt();
    // Sign + verify admission receipt envelope.
    let (_, priv_pub, pub_line) = generate_ed25519_keypair();
    let (_, priv_agent, agent_line) = generate_ed25519_keypair();
    let allowed = parse_allowed_signers(
        format!("pub@ci,role=publisher {pub_line}\nbot@ci,role=agent {agent_line}\n").as_bytes(),
    )
    .unwrap();
    let env = sign_admission_receipt_envelope(&rec, "", &priv_pub).unwrap();
    let (got_rec, got_signer) = verify_admission_receipt_envelope(&env, &allowed).unwrap();
    assert_eq!(got_rec.project_id, rec.project_id);
    assert_eq!(got_signer.principal, "pub@ci");

    // Agent cannot sign admission receipt.
    let bad_env = sign_admission_receipt_envelope(&rec, "", &priv_agent).unwrap();
    assert_reason_code(
        verify_admission_receipt_envelope(&bad_env, &allowed),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );

    // Mismatched subject digest rejected.
    let mut bad_subj_stmt = test_statement(
        PREDICATE_TYPE_ADMISSION,
        &serde_json::to_string(&rec).unwrap(),
    );
    bad_subj_stmt.subject[0]
        .digest
        .insert("sha256".to_string(), "f".repeat(64));
    let forged_env =
        sign_statement(&bad_subj_stmt, SSHSIG_NAMESPACE_ADMISSION, "", &priv_pub).unwrap();
    assert_reason_code(
        verify_admission_receipt_envelope(&forged_env, &allowed),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );
}

#[test]
fn test_validate_waiver_and_security_regressions() {
    let now: DateTime<Utc> = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let exp = now + Duration::hours(24);
    let pol = Policy {
        schema_version: "oath.policy/v1".to_string(),
        project_id: "proj/oath".to_string(),
        target_ref: "refs/heads/main".to_string(),
        mode: "B2".to_string(),
        strict_mode: true,
        trust_epoch: Counter(1),
        salt: "salt".to_string(),
        spec_root_prefixes: None,
        evidence_prefixes: None,
        allow_submodules: false,
        allow_lfs: false,
        allow_multi_assignment: false,
        allow_cross_job_import: false,
        allow_selective_reuse: false,
        default_profile: "go-default".to_string(),
        required_profiles: None,
        required_verifiers: None,
        hard_floors: Default::default(),
        default_new_case_floor: Default::default(),
        allowed_env_vars: None,
        pre_declared_platform_map: None,
        control_patterns: None,
        required_review_quorum: Counter(2),
        require_personal_sig: true,
        max_infra_retries: Counter(0),
        global_worker_budget: Counter(1),
        allow_solo_maintainer: false,
        digest: "a".repeat(64),
    };
    let base = "1".repeat(40);
    let cand = "2".repeat(40);
    let tree = "3".repeat(40);
    let diff = "4".repeat(64);
    let valid = Waiver {
        schema_version: SCHEMA_VERSION_WAIVER.to_string(),
        waiver_id: "w-001".to_string(),
        project_id: pol.project_id.clone(),
        target_ref: pol.target_ref.clone(),
        base_commit: base.clone(),
        candidate_commit: cand.clone(),
        tree_digest: tree.clone(),
        diff_digest: diff.clone(),
        old_policy_digest: pol.digest.clone(),
        new_policy_digest: "b".repeat(64),
        old_spec_digest: "c".repeat(64),
        new_spec_digest: "d".repeat(64),
        affected_cases: None,
        affected_controls: Some(vec!["go.mod".to_string()]),
        permitted_change: "bump golang.org/x/example patch version".to_string(),
        reason: "CVE fix".to_string(),
        signer_id: "alice@example.com".to_string(),
        signer_role: "maintainer".to_string(),
        personal_proof_ref: "github-review:12345".to_string(),
        quorum_signers: Some(vec![
            "alice@example.com".to_string(),
            "bob@example.com".to_string(),
        ]),
        expires_at: Some(exp),
        one_use: true,
        distinct_from_meaning: true,
    };

    validate_waiver(&valid, &pol, &base, &cand, &tree, &diff, now).unwrap();

    // Agent role rejected.
    let mut agent_w = valid.clone();
    agent_w.signer_role = "ai-agent".to_string();
    assert_reason_code(
        validate_waiver(&agent_w, &pol, &base, &cand, &tree, &diff, now),
        REASON_WAIVER_INVALID,
    );

    // Wildcard permitted_change and affected_controls rejected.
    let mut gen_w = valid.clone();
    gen_w.permitted_change = "*".to_string();
    assert_reason_code(
        validate_waiver(&gen_w, &pol, &base, &cand, &tree, &diff, now),
        REASON_WAIVER_INVALID,
    );
    let mut wild_c = valid.clone();
    wild_c.affected_controls = Some(vec!["*".to_string()]);
    assert_reason_code(
        validate_waiver(&wild_c, &pol, &base, &cand, &tree, &diff, now),
        REASON_WAIVER_INVALID,
    );

    // Expired rejected.
    let mut exp_w = valid.clone();
    exp_w.expires_at = Some(now - Duration::minutes(1));
    assert_reason_code(
        validate_waiver(&exp_w, &pol, &base, &cand, &tree, &diff, now),
        REASON_WAIVER_EXPIRED,
    );

    // DistinctFromMeaning required.
    let mut mean_w = valid.clone();
    mean_w.distinct_from_meaning = false;
    assert_reason_code(
        validate_waiver(&mean_w, &pol, &base, &cand, &tree, &diff, now),
        REASON_WAIVER_INVALID,
    );

    // Hard floors cannot be waived.
    for floor in [
        "min_isolation",
        "protected_oracle",
        "signing",
        "mandatory_replay",
        "axiom_floor",
    ] {
        let mut fw = valid.clone();
        fw.affected_controls = Some(vec![floor.to_string()]);
        assert_reason_code(
            validate_waiver(&fw, &pol, &base, &cand, &tree, &diff, now),
            REASON_HARD_FLOOR_VIOLATION,
        );
    }

    // Crypto quorum checks (P0-R4, P2-R1).
    assert_reason_code(
        validate_waiver_crypto_context(
            &valid,
            &pol,
            &base,
            &cand,
            &tree,
            &diff,
            &valid.old_spec_digest,
            &valid.new_spec_digest,
            &valid.new_policy_digest,
            &[],
            now,
        ),
        REASON_WAIVER_INVALID,
    );
    let dup_key_signers = vec![
        SignerIdentity {
            principal: "alice@example.com".to_string(),
            role: "maintainer".to_string(),
            key_id: "same-key".to_string(),
            ..Default::default()
        },
        SignerIdentity {
            principal: "bob@example.com".to_string(),
            role: "maintainer".to_string(),
            key_id: "same-key".to_string(),
            ..Default::default()
        },
    ];
    assert_reason_code(
        validate_waiver_crypto_context(
            &valid,
            &pol,
            &base,
            &cand,
            &tree,
            &diff,
            &valid.old_spec_digest,
            &valid.new_spec_digest,
            &valid.new_policy_digest,
            &dup_key_signers,
            now,
        ),
        REASON_WAIVER_INVALID,
    );
    let two_signers = vec![
        SignerIdentity {
            principal: "alice@example.com".to_string(),
            role: "maintainer".to_string(),
            key_id: "key-a".to_string(),
            ..Default::default()
        },
        SignerIdentity {
            principal: "bob@example.com".to_string(),
            role: "maintainer".to_string(),
            key_id: "key-b".to_string(),
            ..Default::default()
        },
    ];
    validate_waiver_crypto_context(
        &valid,
        &pol,
        &base,
        &cand,
        &tree,
        &diff,
        &valid.old_spec_digest,
        &valid.new_spec_digest,
        &valid.new_policy_digest,
        &two_signers,
        now,
    )
    .unwrap();
}

#[test]
fn test_neon_security_regressions_receipt() {
    let obs = "5".repeat(64);
    // P0-02: case-colliding duplicate key and single wrong-case key rejected.
    let raw = serde_json::to_string(&base_impl_outcome_value()).unwrap();
    let tampered = raw.replace(
        r#""domain_verdict":"pass""#,
        r#""domain_verdict":"fail","DOMAIN_VERDICT":"pass""#,
    );
    assert_reason_code(
        validate_verifier_outcome(tampered.as_bytes(), "salt-v1", &obs),
        REASON_DUPLICATE_JSON_KEY,
    );
    let wrong_case = raw.replace(r#""execution_error":null"#, r#""EXECUTION_ERROR":null"#);
    assert_reason_code(
        validate_verifier_outcome(wrong_case.as_bytes(), "salt-v1", &obs),
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
    );
}

#[cfg(feature = "signing")]
#[test]
fn test_neon_security_regressions_signing() {
    // P0-07: append-only revocation across multiple lines sharing the same key, namespaces, valid-before.
    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let signers_raw = format!(
        "alice@example.com,role=verifier {pub_line}\n\
         alice@example.com,role=verifier revoked {pub_line}\n"
    );
    let allowed = parse_allowed_signers(signers_raw.as_bytes()).unwrap();
    let stmt = test_statement(PREDICATE_TYPE_VERIFIER_OUTCOME, r#"{"ok":true}"#);
    let env = sign_statement(&stmt, SSHSIG_NAMESPACE_VERIFIER, "", &priv_key).unwrap();
    assert!(verify_envelope(&env, SSHSIG_NAMESPACE_VERIFIER, &allowed, &["verifier"]).is_err());

    let ns_signers = parse_allowed_signers(
        format!("alice@example.com,role=verifier namespaces=\"oath-waiver-v1\" {pub_line}\n")
            .as_bytes(),
    )
    .unwrap();
    assert!(verify_envelope(&env, SSHSIG_NAMESPACE_VERIFIER, &ns_signers, &["verifier"]).is_err());

    let expired_signers = parse_allowed_signers(
        format!("alice@example.com,role=verifier valid-before=\"20200101Z\" {pub_line}\n")
            .as_bytes(),
    )
    .unwrap();
    assert!(
        verify_envelope(&env, SSHSIG_NAMESPACE_VERIFIER, &expired_signers, &["verifier"]).is_err()
    );

    // Unknown option fails closed.
    assert!(parse_allowed_signers(
        format!("alice@example.com,role=verifier cert-authority {pub_line}\n").as_bytes()
    )
    .is_err());

    // P2-R1: Single key assigned to two principals cannot satisfy quorum=2.
    let (_, priv2, pub2_line) = generate_ed25519_keypair();
    let dup_key_allowed = parse_allowed_signers(
        format!(
            "alice@example.com,role=maintainer {pub2_line}\n\
             bob@example.com,role=maintainer {pub2_line}\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let w_stmt = test_statement(PREDICATE_TYPE_WAIVER, r#"{"ok":true}"#);
    let mut w_env = sign_statement(&w_stmt, SSHSIG_NAMESPACE_WAIVER, "", &priv2).unwrap();
    add_statement_signature(&mut w_env, SSHSIG_NAMESPACE_WAIVER, "", &priv2).unwrap();
    assert_reason_code(
        verify_envelope_quorum(
            &w_env,
            SSHSIG_NAMESPACE_WAIVER,
            &dup_key_allowed,
            &["maintainer"],
            2,
            Utc::now(),
        ),
        REASON_WAIVER_INVALID,
    );

    // P1-18: PredicateType / namespace mismatch, null predicate, empty required_roles.
    let adm_stmt = test_statement(PREDICATE_TYPE_ADMISSION, r#"{"ok":true}"#);
    assert!(sign_statement(&adm_stmt, SSHSIG_NAMESPACE_VERIFIER, "", &priv_key).is_err());
    let mut null_pred = adm_stmt.clone();
    null_pred.predicate = RawValue::from_string("null".to_string()).unwrap();
    assert!(sign_statement(&null_pred, SSHSIG_NAMESPACE_ADMISSION, "", &priv_key).is_err());
    let adm_env = sign_statement(&adm_stmt, SSHSIG_NAMESPACE_ADMISSION, "", &priv_key).unwrap();
    assert!(verify_envelope(&adm_env, SSHSIG_NAMESPACE_ADMISSION, &allowed, &[]).is_err());
}

#[test]
fn test_audit_sanitize_build_and_store_r52() {
    // SanitizePeerFinding checks.
    let dirty = "\x1b[31mFAIL\x1b[0m \x00<script>alert(1)</script><b>bad</b> ![img](http://evil) [click](javascript:void(0)) ```sh\n$(whoami)\n``` x=1";
    let clean = sanitize_peer_finding(
        &DiagnosticFinding {
            reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
            case_id: "TestSort\x1b[32m".to_string(),
            path: "pkg/sort.go\x07".to_string(),
            retryable: false,
            counterexample: dirty.to_string(),
        },
        false,
    );
    assert_eq!(clean.case_id, "TestSort");
    assert_eq!(clean.path, "pkg/sort.go");
    for forbidden in ["\x1b", "\x00", "<script", "alert(1)", "<b>", "javascript:", "```", "$(whoami)", "http://evil"] {
        assert!(!clean.counterexample.contains(forbidden), "leaked {forbidden:?}");
    }
    assert!(clean.counterexample.contains("x=1"));

    // Nested XSS & CaseID/Path stripping (P2-P2-1).
    let xss = sanitize_peer_finding(
        &DiagnosticFinding {
            reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
            case_id: "TestA<img src=x onerror=alert(1)>$(whoami)`id`".to_string(),
            path: "pkg/[click](javascript:alert(1))/foo.go".to_string(),
            retryable: false,
            counterexample: "<scr<script>ipt>alert(1)</scr</script>ipt> `rm -rf /`".to_string(),
        },
        false,
    );
    for bad in ["<img", "onerror", "$(whoami)", "`", "javascript:"] {
        assert!(!xss.case_id.contains(bad) && !xss.path.contains(bad));
    }
    assert!(!xss.counterexample.to_lowercase().contains("<script"));
    assert!(!xss.counterexample.contains('`'));

    // UTF-8 truncation <= 4096 bytes.
    let trunc = sanitize_peer_finding(
        &DiagnosticFinding {
            reason_code: REASON_REQUIRED_CASE_FAILED.to_string(),
            case_id: String::new(),
            path: String::new(),
            retryable: false,
            counterexample: "🔥".repeat(2000),
        },
        false,
    );
    assert!(trunc.counterexample.len() <= MAX_PEER_WITNESS_BYTES);

    // BuildAuditRecord.
    let raw_big = "abcdef0123".repeat(100);
    let (rec, stored) = build_audit_record(raw_big.as_bytes(), Some(256), "unknown_code", "30d");
    assert_eq!(rec.integrity_digest, sha256_hex(raw_big.as_bytes()));
    assert_eq!(rec.byte_size, Counter(raw_big.len() as u64));
    assert!(rec.truncated);
    assert_eq!(stored.len(), 256);
    assert_eq!(rec.reason_code, REASON_POLICY_VIOLATION);

    // Audit store roundtrip + tamper detection + symlink/perm rejection.
    let base = tempfile::tempdir().unwrap();
    let audit_dir = base.path().join("private").join("audit");
    let raw = b"secret_path=/etc/shadow\nraw diagnostic line 2\n";
    let written = write_audit_entry(
        &audit_dir,
        raw,
        Some(DEFAULT_MAX_AUDIT_BYTES),
        REASON_POLICY_VIOLATION,
        DEFAULT_AUDIT_RETENTION,
    )
    .unwrap();
    let aid = audit_id_from_digest(&written.integrity_digest).unwrap();
    assert_eq!(aid, written.audit_id);

    let dir_mode = fs::symlink_metadata(&audit_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode & 0o077, 0);
    let meta_mode = fs::symlink_metadata(audit_dir.join(format!("{aid}.meta.json")))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(meta_mode, 0o600);

    let (got_rec, got_blob) = read_audit_record(&audit_dir, &aid).unwrap();
    assert_eq!(got_rec.integrity_digest, written.integrity_digest);
    assert_eq!(got_blob, raw);

    // Truncated entry & P2-P1-2 tamper detection.
    let big = "SENSITIVE_LOG_0123456789".repeat(20);
    let trec = write_audit_entry(&audit_dir, big.as_bytes(), Some(32), REASON_BUILD_FAILED, "30d")
        .unwrap();
    assert!(trec.truncated);
    assert_eq!(trec.integrity_digest, sha256_hex(big.as_bytes()));
    let (_, tblob) = read_audit_record(&audit_dir, &trec.audit_id).unwrap();
    assert_eq!(tblob.len(), 32);

    let tblob_path = audit_dir.join(format!("{}.blob", trec.audit_id));
    fs::write(&tblob_path, "X".repeat(32)).unwrap();
    assert!(read_audit_record(&audit_dir, &trec.audit_id).is_err());
    fs::write(&tblob_path, "X").unwrap();
    assert!(read_audit_record(&audit_dir, &trec.audit_id).is_err());
    fs::write(&tblob_path, big.as_bytes()).unwrap();
    assert!(read_audit_record(&audit_dir, &trec.audit_id).is_err());

    // Symlinked ancestor rejected without creating leaf (P2-P0-1).
    let target = tempfile::tempdir().unwrap();
    let sym = base.path().join("sym-audit");
    std::os::unix::fs::symlink(target.path(), &sym).unwrap();
    assert_reason_code(
        validate_audit_dir_path(&sym),
        REASON_ESCAPING_SYMLINK_OR_COLLISION,
    );
    let real_sub = target.path().join("sub");
    fs::create_dir(&real_sub).unwrap();
    fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o700)).unwrap();
    assert_reason_code(
        validate_audit_dir_path(sym.join("sub")),
        REASON_ESCAPING_SYMLINK_OR_COLLISION,
    );
    assert_reason_code(
        write_audit_entry(
            sym.join("sub").join("new_leaf"),
            raw,
            Some(1024),
            REASON_POLICY_VIOLATION,
            "30d",
        ),
        REASON_ESCAPING_SYMLINK_OR_COLLISION,
    );
    assert!(!real_sub.join("new_leaf").exists());

    // Permissive 0755 dir rejected.
    let perm_dir = base.path().join("perm-0755");
    fs::create_dir(&perm_dir).unwrap();
    fs::set_permissions(&perm_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_reason_code(validate_audit_dir_path(&perm_dir), REASON_POLICY_VIOLATION);

    // Private JSON file roundtrip.
    let priv_dir = base.path().join("priv-json");
    assert!(read_private_json_file(&priv_dir, "state.json", 1024)
        .unwrap()
        .is_none());
    write_private_json_file(&priv_dir, "state.json", br#"{"ok":true}"#).unwrap();
    assert_eq!(
        read_private_json_file(&priv_dir, "state.json", 1024)
            .unwrap()
            .unwrap(),
        br#"{"ok":true}"#
    );
    assert!(write_private_json_file(&priv_dir, "../escape.json", b"{}").is_err());

    // SanitizeGateEvaluation.
    let dirty_pv = GateEvaluation {
        schema_version: String::new(),
        eval_id: "e1".to_string(),
        project_id: "p".to_string(),
        target_ref: "refs/heads/main".to_string(),
        base_commit: "1".repeat(40),
        candidate_commit: "2".repeat(40),
        candidate_tree: "3".repeat(40),
        view: AuthoritativeView::default(),
        status: GateStatus::PolicyViolation,
        reason_code: "unlisted_secret_code".to_string(),
        retryable: false,
        active_policy_digest: String::new(),
        expected_spec_digest: String::new(),
        actual_spec_digest: String::new(),
        existing_outcome_digests: None,
        open_obligations: Some(vec![OpenObligation {
            id: "ob-secret".to_string(),
            kind: "control".to_string(),
            reason_code: REASON_POLICY_VIOLATION.to_string(),
            detail: "leaked /etc/shadow".to_string(),
        }]),
        open_decisions: Some(vec![OpenDecision {
            id: "dec-secret".to_string(),
            kind: "exception".to_string(),
            summary: "secret summary".to_string(),
            scope: ".oath/internal".to_string(),
            reason_code: REASON_POLICY_VIOLATION.to_string(),
        }]),
        findings: Some(vec![DiagnosticFinding {
            reason_code: REASON_PROHIBITED_CONTROL_MUTATION.to_string(),
            case_id: "secret-case".to_string(),
            path: ".oath/secret".to_string(),
            retryable: false,
            counterexample: "TOKEN=supersecret".to_string(),
        }]),
        audit_record_digest: written.integrity_digest.clone(),
        evaluated_at: Utc::now(),
    };
    let clean_pv = sanitize_gate_evaluation(&dirty_pv);
    assert_eq!(clean_pv.reason_code, REASON_POLICY_VIOLATION);
    assert_eq!(clean_pv.audit_record_digest, written.integrity_digest);
    let f = &clean_pv.findings.unwrap()[0];
    assert!(f.case_id.is_empty() && f.path.is_empty() && f.counterexample.is_empty());
    let ob = &clean_pv.open_obligations.unwrap()[0];
    assert!(ob.id.is_empty() && ob.detail.is_empty());
    let dec = &clean_pv.open_decisions.unwrap()[0];
    assert!(dec.id.is_empty() && dec.summary.is_empty() && dec.scope.is_empty());
}
