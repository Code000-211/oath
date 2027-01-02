#![allow(dead_code)]

use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use oath_core::enrollment::EnvelopeVerifier;
use oath_core::jcs::{canonicalize_json, sha256_hex};
use oath_core::policy::parse_policy;
use oath_core::profiles::formal_design::DerivedObligation;
use oath_core::spec::{
    ContractGraph, DependencyEdge, DomainFact, Node, NodeType, SCHEMA_VERSION_SPEC_CHANGE,
};
use oath_core::types::{
    AdmissionReceipt, AssignmentSnapshot, AuthoritativeView, CaseOutcomeStatus, Counter,
    DSSEEnvelope, DesignOutcomePayload, DomainVerdict, GateStatus, ImplOutcomePayload,
    InTotoStatement, InTotoSubject, Inventory, InventoryCase, IsolationProperties, IsolationTier,
    NullableError, OathError, ObservedCase, PlatformRule, Policy, SignerIdentity, SourceManifest,
    SubjectKind, VerifierOutcome, IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_ADMISSION,
    SCHEMA_VERSION_ADMISSION, SCHEMA_VERSION_POLICY, SCHEMA_VERSION_SOURCE_MANIFEST,
    SCHEMA_VERSION_VERIFIER_OUTCOME, SSHSIG_NAMESPACE_ADMISSION,
};
use oath_evidence::dsse::{sign_statement, verify_envelope_quorum};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;

pub const TEST_PROJECT_ID: &str = "github.com/example/oath-contract";
pub const TEST_TARGET_REF: &str = "refs/heads/main";
pub const TEST_SALT: &str = "salt-core-contract-v1";
pub const TEST_PROFILE: &str = "go-core";
pub const TEST_VERIFIER: &str = "gotest-tier2";
pub const TEST_GROUP: &str = "grp-main";

pub fn test_platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}/{arch}")
}

pub fn sha256_str(s: &str) -> String {
    sha256_hex(s.as_bytes())
}

pub fn sha256_bytes(b: &[u8]) -> String {
    sha256_hex(b)
}

pub fn from_json<T: DeserializeOwned>(v: serde_json::Value) -> T {
    serde_json::from_value(v).expect("decode test JSON fixture")
}

pub fn default_tier2_props() -> IsolationProperties {
    IsolationProperties {
        ephemeral_sandbox: true,
        read_only_inputs: true,
        private_writable_outputs: true,
        clean_home_tmp: true,
        network_denied: true,
        resource_limits_enforced: true,
        external_supervisor: true,
        held_out_controller: false,
    }
}

pub fn default_policy() -> Policy {
    let raw = serde_json::to_vec(&json!({
        "schema_version": SCHEMA_VERSION_POLICY,
        "project_id": TEST_PROJECT_ID,
        "target_ref": TEST_TARGET_REF,
        "mode": "B2",
        "trust_epoch": "1",
        "salt": TEST_SALT,
        "spec_root_prefixes": [
            ".oath/spec-chain",
            ".oath/policy.json",
            ".oath/allowed_signers",
            ".oath/revocations"
        ],
        "evidence_prefixes": [
            ".oath/evidence",
            ".oath/receipts",
            ".oath/audit"
        ],
        "default_profile": TEST_PROFILE,
        "required_profiles": [TEST_PROFILE],
        "required_verifiers": [TEST_VERIFIER],
        "required_review_quorum": "1",
        "require_personal_sig": true,
        "max_infra_retries": "2",
        "global_worker_budget": "8",
        "hard_floors": {
            "min_isolation_tier": 2,
            "require_verified_tier2": true,
            "oracle_independence": "protected_blackbox",
            "evidence_kind": "go_test_json",
            "coverage_mode": "enumerated",
            "min_bound": "1",
            "replay_required": false
        },
        "default_new_case_floor": {
            "min_isolation_tier": 2,
            "require_verified_tier2": true,
            "oracle_independence": "protected_blackbox",
            "evidence_kind": "go_test_json",
            "coverage_mode": "enumerated",
            "min_bound": "1"
        }
    }))
    .expect("marshal default policy");
    parse_policy(&raw).expect("parse default policy")
}

pub fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Oath Test")
        .env("GIT_AUTHOR_EMAIL", "test@oath.dev")
        .env("GIT_COMMITTER_NAME", "Oath Test")
        .env("GIT_COMMITTER_EMAIL", "test@oath.dev")
        .output()
        .unwrap_or_else(|e| panic!("spawn git {}: {e}", args.join(" ")));
    assert!(
        out.status.success(),
        "git {} failed: {}\n{}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

pub fn init_git_repo(dir: &Path) {
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.name", "Oath Test"]);
    run_git(dir, &["config", "user.email", "test@oath.dev"]);
}

pub fn write_file(root: &Path, rel: &str, content: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
    }
    fs::write(&full, content).unwrap_or_else(|e| panic!("write {}: {e}", full.display()));
}

pub fn commit_files(dir: &Path, msg: &str, files: &[(&str, &str)]) -> String {
    for (rel, content) in files {
        write_file(dir, rel, content.as_bytes());
        run_git(dir, &["add", "--", rel]);
    }
    run_git(dir, &["commit", "--allow-empty", "-m", msg]);
    run_git(dir, &["rev-parse", "HEAD"])
}

pub fn assert_gate_status(err: &OathError, want_status: GateStatus, want_reason: Option<&str>) {
    match err {
        OathError::Gate {
            status,
            reason_code,
            ..
        } => {
            assert_eq!(
                *status, want_status,
                "expected gate status {want_status:?}, got {status:?} (reason={reason_code:?}, err={err})"
            );
            if let Some(r) = want_reason {
                assert_eq!(
                    &**reason_code, r,
                    "expected reason {r:?}, got {reason_code:?} (err={err})"
                );
            }
        }
        other => panic!("expected OathError::Gate({want_status:?}), got {other:?}"),
    }
}

/// Real `EnvelopeVerifier` delegating directly to `oath_evidence::dsse::verify_envelope_quorum`.
pub struct EvidenceEnvelopeVerifier;

impl EnvelopeVerifier for EvidenceEnvelopeVerifier {
    fn verify_envelope_quorum(
        &self,
        env: &DSSEEnvelope,
        namespace: &str,
        allowed: &[SignerIdentity],
        allowed_roles: &[&str],
        min_quorum: usize,
        now: DateTime<Utc>,
    ) -> Result<(InTotoStatement, Vec<SignerIdentity>), OathError> {
        verify_envelope_quorum(env, namespace, allowed, allowed_roles, min_quorum, now)
    }
}

pub fn make_observed_case(
    id: &str,
    package: &str,
    purpose: &str,
    status: CaseOutcomeStatus,
    platform: &str,
) -> ObservedCase {
    ObservedCase {
        id: id.to_string(),
        package: package.to_string(),
        test: id.to_string(),
        leaf: id.to_string(),
        purpose: purpose.to_string(),
        status,
        duration_ms: Counter(0),
        terminal_count: Counter(1),
        platform: platform.to_string(),
        independent: true,
        event_id: String::new(),
        diagnostic: String::new(),
    }
}

pub fn make_formal_outcome(
    obl: &DerivedObligation,
    cand_commit: &str,
    passed: bool,
) -> VerifierOutcome {
    let verdict = if passed {
        DomainVerdict::Pass
    } else {
        DomainVerdict::Fail
    };
    let plat = if obl.platform.is_empty() {
        test_platform()
    } else {
        obl.platform.clone()
    };
    let mut out = VerifierOutcome {
        schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        subject_kind: obl.subject_kind,
        manifest_digest: sha256_str(&format!("manifest-{cand_commit}")),
        purpose: obl.check_kind.clone(),
        group: "formal".to_string(),
        obligation_revision: "rev-1".to_string(),
        dependency_manifest_digest: sha256_str("deps"),
        policy_digest: sha256_str("pol"),
        spec_identity: "spec-v1".to_string(),
        trust_epoch: Counter(1),
        salt: TEST_SALT.to_string(),
        observable_inputs_digest: sha256_str(&format!("obs-{}", obl.id)),
        run_id: format!("run-{}", obl.id),
        shard_id: "0".to_string(),
        verifier_id: "formal-verifier".to_string(),
        verifier_binary_digest: sha256_str("vbin"),
        checker_id: "formal-checker".to_string(),
        checker_digest: sha256_str("cbin"),
        invocation_digest: sha256_str("inv"),
        environment_digest: sha256_str("env"),
        platform: plat.clone(),
        profile: "formal-design".to_string(),
        actual_isolation_tier: IsolationTier::Tier2,
        actual_isolation_props: default_tier2_props(),
        trust_domain: "verifier".to_string(),
        evidence_kind: obl.check_kind.clone(),
        oracle_independence: "protected_blackbox".to_string(),
        coverage_mode: String::new(),
        toolchain_constraint: String::new(),
        proof_format: String::new(),
        independent_observer: true,
        complete: true,
        bounds: Counter(1),
        seed: String::new(),
        replay_status: "replayed".to_string(),
        observed_assumptions: None,
        permitted_assumptions: None,
        observed_axioms: None,
        permitted_axioms: None,
        domain_verdict: verdict,
        execution_error: NullableError::null(),
        design: None,
        implementation: None,
    };
    if obl.subject_kind == SubjectKind::Design {
        out.design = Some(DesignOutcomePayload {
            statement_id: obl.statement_id.clone(),
            target_digest: obl.target_digest.clone(),
            domain_digest: obl.domain_digest.clone(),
            transitive_deps: if obl.transitive_deps.is_empty() {
                None
            } else {
                Some(obl.transitive_deps.clone())
            },
            qualification_digest: sha256_str(&format!("qual-{}", obl.id)),
            proof_or_model_digest: sha256_str(&format!("proof-{}", obl.id)),
            observed_solver_verdict: obl.expected_solver_verdict.clone(),
        });
        if !obl.protected_query_type.is_empty() {
            out.purpose = obl.protected_query_type.clone();
        }
    } else {
        let st = if passed {
            CaseOutcomeStatus::Pass
        } else {
            CaseOutcomeStatus::Fail
        };
        let cases: Vec<ObservedCase> = obl
            .required_cases
            .iter()
            .map(|cid| make_observed_case(cid, "pkg", &obl.check_kind, st, &test_platform()))
            .collect();
        let tree = sha256_str(&format!("tree-{cand_commit}"))[..40].to_string();
        out.implementation = Some(ImplOutcomePayload {
            producing_commit: cand_commit.to_string(),
            candidate_tree: tree.clone(),
            source_manifest: SourceManifest {
                schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
                commit_oid: cand_commit.to_string(),
                tree_oid: tree,
                entries: Vec::new(),
                digest: out.manifest_digest.clone(),
            },
            tested_object_digest: sha256_str(&format!("obj-{cand_commit}")),
            effective_config_digest: sha256_str("cfg"),
            build_provenance_digest: String::new(),
            observable_git_inputs: None,
            expected_scope: Some(vec!["pkg".to_string()]),
            observed_cases: Some(cases),
            case_claim_links: None,
        });
    }
    out
}

pub fn make_node(id: &str, node_type: NodeType, statement: &str) -> Node {
    Node::new(id, node_type, statement)
}

pub fn make_contract_graph_base() -> ContractGraph {
    let mut rule_a = make_node("RULE_A", NodeType::FormalLeaf, "rule A holds");
    rule_a.parent_id = "PARENT".to_string();
    rule_a.guarantees = vec!["g-a-v1".to_string()];
    rule_a.fact_refs = vec!["F_A".to_string()];
    rule_a.required_cases = vec!["fix-a".to_string()];

    let mut rule_b = make_node("RULE_B", NodeType::FormalLeaf, "rule B holds");
    rule_b.parent_id = "PARENT".to_string();
    rule_b.guarantees = vec!["g-b-v1".to_string()];
    rule_b.fact_refs = vec!["F_B".to_string()];
    rule_b.required_cases = vec!["fix-b".to_string()];

    let mut indep_c = make_node("INDEP_C", NodeType::FormalLeaf, "independent C");
    indep_c.guarantees = vec!["g-c-v1".to_string()];
    indep_c.fact_refs = vec!["F_B".to_string()];
    indep_c.required_cases = vec!["fix-c".to_string()];

    let mut dep_a = make_node("DEP_A", NodeType::FormalLeaf, "depends on A");
    dep_a.assumptions = vec!["g-a-v1".to_string()];
    dep_a.guarantees = vec!["g-dep-a".to_string()];
    dep_a.required_cases = vec!["fix-dep-a".to_string()];

    let mut parent = make_node("PARENT", NodeType::CompositeGoal, "root goal");
    parent.guarantees = vec!["g-root".to_string()];

    ContractGraph {
        schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        graph_id: "g-main".to_string(),
        revision: "rev-1".to_string(),
        domain_facts: vec![
            DomainFact {
                id: "F_A".to_string(),
                content: "int64 bounds".to_string(),
                ..Default::default()
            },
            DomainFact {
                id: "F_B".to_string(),
                content: "utf8 valid".to_string(),
                ..Default::default()
            },
        ],
        nodes: vec![parent, rule_a, rule_b, indep_c, dep_a],
        edges: vec![DependencyEdge {
            id: "E_A_DEP".to_string(),
            name: "a-to-dep".to_string(),
            provider_id: "RULE_A".to_string(),
            consumer_id: "DEP_A".to_string(),
            guarantee_ref: "g-a-v1".to_string(),
            assumption_ref: "g-a-v1".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

pub fn micropi_graph(graph_id: &str, rev: &str, stmt: &str) -> ContractGraph {
    ContractGraph {
        schema_version: SCHEMA_VERSION_SPEC_CHANGE.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        graph_id: graph_id.to_string(),
        revision: rev.to_string(),
        nodes: vec![make_node("leaf-1", NodeType::FormalLeaf, stmt)],
        ..Default::default()
    }
}

#[allow(clippy::too_many_arguments)]
pub fn make_signed_admission_receipt_env(
    base_oid: &str,
    cand_oid: &str,
    cand_tree: &str,
    case_id: &str,
    now: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    pub_key_id: &str,
    pub_priv: &SigningKey,
) -> (DSSEEnvelope, AdmissionReceipt, String) {
    let plat = test_platform();
    let inv: Inventory = from_json(json!({
        "schema_version": "oath.inventory/v1",
        "profile": TEST_PROFILE,
        "platform": plat,
        "cases": [{
            "id": case_id,
            "suite": "pkg",
            "leaf": case_id,
            "purpose": "unit",
            "profile": TEST_PROFILE,
            "platform_rule": { "required_platforms": [plat] },
            "commitment": {
                "min_isolation_tier": 1,
                "oracle_independence": "protected_blackbox",
                "evidence_kind": "go_test_json",
                "coverage_mode": "enumerated"
            }
        }]
    }));
    let obs = make_observed_case(case_id, "pkg", "unit", CaseOutcomeStatus::Pass, &plat);
    let rec: AdmissionReceipt = from_json(json!({
        "schema_version": SCHEMA_VERSION_ADMISSION,
        "project_id": TEST_PROJECT_ID,
        "target_ref": TEST_TARGET_REF,
        "base_commit": base_oid,
        "candidate_commit": cand_oid,
        "candidate_tree": cand_tree,
        "source_manifest_digest": sha256_str("manifest"),
        "view": {
            "mode": "git_only",
            "base_commit": base_oid,
            "view_digest": sha256_str("view")
        },
        "active_policy_digest": sha256_str("pol"),
        "proposed_policy_digest": sha256_str("pol"),
        "expected_spec_digest": sha256_str("spec"),
        "actual_spec_digest": sha256_str("spec"),
        "trust_epoch": "1",
        "required_signers": ["verifier-1"],
        "assignment_snapshot": {
            "snapshot_id": "snap-1",
            "authoritative_lookup": true,
            "authoritative_absent": true
        },
        "required_profiles": [TEST_PROFILE],
        "required_verifiers": [TEST_VERIFIER],
        "expected_inventory": inv,
        "next_inventory": inv,
        "observed_cases": [obs],
        "sealed_group_ids": ["grp-1"],
        "sealed_run_ids": ["run-1"],
        "impl_evidence_digests": [sha256_str("ev-1")],
        "status": "eligible",
        "issued_at": now.to_rfc3339(),
        "expires_at": expires_at.map(|t| t.to_rfc3339()),
    }));
    // Sanity-use imports so unused warnings never fire if helpers vary
    let _ = (
        std::marker::PhantomData::<AuthoritativeView>,
        std::marker::PhantomData::<AssignmentSnapshot>,
        std::marker::PhantomData::<InventoryCase>,
        std::marker::PhantomData::<PlatformRule>,
    );
    let raw = serde_json::to_vec(&rec).expect("marshal AdmissionReceipt");
    let canon = canonicalize_json(&raw).expect("canonicalize AdmissionReceipt");
    let digest = sha256_bytes(&canon);
    let mut subject_digest = std::collections::BTreeMap::new();
    subject_digest.insert("sha256".to_string(), digest.clone());
    let stmt = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
        subject: vec![InTotoSubject {
            name: TEST_TARGET_REF.to_string(),
            digest: subject_digest,
        }],
        predicate_type: PREDICATE_TYPE_ADMISSION.to_string(),
        predicate: serde_json::value::RawValue::from_string(
            String::from_utf8(canon).expect("utf8 canon"),
        )
        .expect("raw predicate"),
    };
    let env = sign_statement(&stmt, SSHSIG_NAMESPACE_ADMISSION, pub_key_id, pub_priv)
        .expect("sign admission envelope");
    (env, rec, digest)
}
