#![allow(dead_code)]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Duration, TimeZone, Utc};
use ed25519_dalek::SigningKey;
use git_core::{DiffBackendPolicy, GitSession, Oid};
use oath_core::diff::GitDiffEntry;
use oath_core::jcs::{canonical_json_and_sha256, sha256_hex as core_sha256_hex};
use oath_core::manifest::build_source_manifest;
use oath_core::policy::{classify_zone, parse_policy};
use oath_core::types::{
    AdmissionReceipt, AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState,
    AssuranceDimensions, AuthoritativeView, CaseOutcomeStatus, Counter, DSSEEnvelope,
    DeploymentMode, DomainVerdict, GateStatus, ImplOutcomePayload, InTotoStatement, Inventory,
    InventoryCase, IsolationProperties, IsolationTier, NullableError, ObservedCase, OracleControl,
    PlatformRule, Policy, SignerIdentity, SourceManifest, SubjectKind, VerifierOutcome, Waiver,
    Zone, SCHEMA_VERSION_ADMISSION, SCHEMA_VERSION_POLICY, SCHEMA_VERSION_VERIFIER_OUTCOME,
    SCHEMA_VERSION_WAIVER,
};
use oath_evidence::dsse::sign_statement;
use oath_evidence::keys::{generate_ed25519_keypair, parse_openssh_public_key};
use oath_gate::evaluator::{DefaultPolicyEngine, DefaultReceiptService, Evaluator, GateInput, GateOutput};
use oath_gate::review::{Resolver, Store};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;

pub const TEST_PROJECT_ID: &str = "github.com/example/oath-contract";
pub const TEST_TARGET_REF: &str = "refs/heads/main";
pub const TEST_SALT: &str = "salt-core-contract-v1";
pub const TEST_PROFILE: &str = "go-core";
pub const TEST_VERIFIER: &str = "gotest-tier2";
pub const TEST_GROUP: &str = "grp-main";

pub fn test_platform() -> String {
    let os = std::env::consts::OS;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}/{arch}")
}

pub fn sha256_hex(b: &[u8]) -> String {
    core_sha256_hex(b)
}

pub fn sha256_canonical<T: serde::Serialize>(val: &T) -> String {
    let (_, digest) = canonical_json_and_sha256(val).expect("canonical_json_and_sha256");
    digest
}

pub struct TestEnv {
    pub _repo_tmp: TempDir,
    pub _review_tmp: TempDir,
    pub repo_dir: PathBuf,
    pub pol_engine: DefaultPolicyEngine,
    pub receipt_svc: DefaultReceiptService,
    pub review_store: Arc<Store>,
    pub resolver: Resolver,
    pub evaluator: Evaluator,
    pub pol: Policy,
    pub verifier_priv: SigningKey,
    pub verifier_line: String,
    pub verifier_id: SignerIdentity,
    pub agent_priv: SigningKey,
    pub agent_line: String,
    pub agent_id: SignerIdentity,
    pub maint_priv: SigningKey,
    pub maint_line: String,
    pub maint_id: SignerIdentity,
    pub now: DateTime<Utc>,
}

impl TestEnv {
    pub fn new() -> Self {
        let repo_tmp = TempDir::new().expect("create repo tempdir");
        let repo_dir = repo_tmp.path().to_path_buf();
        init_git_repo(&repo_dir);

        let review_tmp = TempDir::new().expect("create review tempdir");
        let review_store = Arc::new(
            Store::open(Some(review_tmp.path().join("review.json"))).expect("Store::open"),
        );
        let resolver = Resolver::new(Some(Arc::clone(&review_store)));
        let evaluator = Evaluator::new(Some(resolver.clone()));

        let (_v_pub, v_priv, v_line) = generate_ed25519_keypair();
        let (_a_pub, a_priv, a_line) = generate_ed25519_keypair();
        let (_m_pub, m_priv, m_line) = generate_ed25519_keypair();

        let (_, v_key_id) = parse_openssh_public_key(&v_line).expect("parse verifier key");
        let (_, a_key_id) = parse_openssh_public_key(&a_line).expect("parse agent key");
        let (_, m_key_id) = parse_openssh_public_key(&m_line).expect("parse maintainer key");

        let pol = default_policy();
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();

        Self {
            _repo_tmp: repo_tmp,
            _review_tmp: review_tmp,
            repo_dir,
            pol_engine: DefaultPolicyEngine,
            receipt_svc: DefaultReceiptService,
            review_store,
            resolver,
            evaluator,
            pol,
            verifier_priv: v_priv,
            verifier_line: v_line.clone(),
            verifier_id: SignerIdentity {
                principal: "ci-verifier@oath.dev".to_string(),
                role: "verifier".to_string(),
                public_key: v_line,
                key_id: v_key_id,
                revoked: false,
                valid_after: None,
                valid_before: None,
                namespaces: Vec::new(),
            },
            agent_priv: a_priv,
            agent_line: a_line.clone(),
            agent_id: SignerIdentity {
                principal: "agent@oath.dev".to_string(),
                role: "agent".to_string(),
                public_key: a_line,
                key_id: a_key_id,
                revoked: false,
                valid_after: None,
                valid_before: None,
                namespaces: Vec::new(),
            },
            maint_priv: m_priv,
            maint_line: m_line.clone(),
            maint_id: SignerIdentity {
                principal: "alice@oath.dev".to_string(),
                role: "maintainer".to_string(),
                public_key: m_line,
                key_id: m_key_id,
                revoked: false,
                valid_after: None,
                valid_before: None,
                namespaces: Vec::new(),
            },
            now,
        }
    }

    pub fn git_session(&self) -> GitSession {
        GitSession::open(&self.repo_dir).expect("GitSession::open")
    }

    pub fn make_manifest(&self, commit_oid: &str) -> SourceManifest {
        let session = self.git_session();
        let oid = Oid::from_hex(commit_oid).expect("valid commit oid");
        let snap = session.open_commit(oid).expect("open_commit");
        let built = build_source_manifest(
            &session,
            &snap,
            self.pol.allow_submodules,
            self.pol.allow_lfs,
        )
        .expect("build_source_manifest");
        built.manifest
    }

    pub fn make_diff(&self, base_oid: &str, cand_oid: &str) -> Vec<GitDiffEntry> {
        let session = self.git_session();
        let b_snap = session
            .open_commit(Oid::from_hex(base_oid).expect("base oid"))
            .expect("open base");
        let c_snap = session
            .open_commit(Oid::from_hex(cand_oid).expect("cand oid"))
            .expect("open cand");
        let report = session
            .diff_trees(b_snap.tree_oid, c_snap.tree_oid, DiffBackendPolicy::Auto)
            .expect("diff_trees");
        report
            .entries
            .into_iter()
            .map(|e| GitDiffEntry {
                status: e.status,
                old_path: String::from_utf8_lossy(&e.old_path).into_owned(),
                new_path: String::from_utf8_lossy(&e.new_path).into_owned(),
                old_mode: e.old_mode,
                new_mode: e.new_mode,
                old_oid: e.old_oid,
                new_oid: e.new_oid,
                symlink_target: String::from_utf8_lossy(&e.symlink_target).into_owned(),
            })
            .collect()
    }

    pub fn default_inventory(&self, ids: &[&str]) -> Inventory {
        let plat = test_platform();
        let cases = ids
            .iter()
            .map(|id| InventoryCase {
                id: (*id).to_string(),
                suite: "example.com/pkg".to_string(),
                leaf: (*id).to_string(),
                param_id: String::new(),
                purpose: "contract".to_string(),
                profile: TEST_PROFILE.to_string(),
                platform_rule: PlatformRule::default(),
                commitment: AssuranceDimensions {
                    min_isolation_tier: IsolationTier::Tier2 as i32,
                    require_verified_tier2: true,
                    oracle_independence: "protected_blackbox".to_string(),
                    evidence_kind: "go_test_json".to_string(),
                    coverage_mode: "enumerated".to_string(),
                    min_bound: Counter(1),
                    ..Default::default()
                },
                claim_ids: None,
            })
            .collect();
        Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: TEST_PROFILE.to_string(),
            platform: plat,
            cases,
        }
    }

    pub fn passing_obs(&self, ids: &[&str]) -> Vec<ObservedCase> {
        let plat = test_platform();
        ids.iter()
            .map(|id| {
                let h = sha256_hex(id.as_bytes());
                ObservedCase {
                    id: (*id).to_string(),
                    package: "example.com/pkg".to_string(),
                    test: (*id).to_string(),
                    leaf: (*id).to_string(),
                    purpose: "contract".to_string(),
                    status: CaseOutcomeStatus::Pass,
                    duration_ms: Counter(5),
                    terminal_count: Counter(1),
                    platform: plat.clone(),
                    independent: true,
                    diagnostic: String::new(),
                    event_id: format!("evt-{}", &h[..12]),
                }
            })
            .collect()
    }

    pub fn make_impl_outcome(
        &self,
        run_id: &str,
        cand_commit: &str,
        manifest: Option<&SourceManifest>,
        spec_digest: &str,
        obs: Vec<ObservedCase>,
    ) -> VerifierOutcome {
        let (tree, md, sm) = match manifest {
            Some(m) => (m.tree_oid.clone(), m.digest.clone(), m.clone()),
            None => (
                String::new(),
                String::new(),
                SourceManifest {
                    schema_version: String::new(),
                    commit_oid: String::new(),
                    tree_oid: String::new(),
                    entries: Vec::new(),
                    digest: String::new(),
                },
            ),
        };
        let expected: Vec<String> = obs.iter().map(|o| o.id.clone()).collect();
        let obs_inputs = format!("{cand_commit}|{tree}|{md}|{}", self.pol.salt);
        VerifierOutcome {
            schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
            project_id: TEST_PROJECT_ID.to_string(),
            subject_kind: SubjectKind::Implementation,
            manifest_digest: md,
            purpose: "contract".to_string(),
            group: TEST_GROUP.to_string(),
            obligation_revision: "rev-1".to_string(),
            dependency_manifest_digest: sha256_hex(b"deps-v1"),
            policy_digest: self.pol.digest.clone(),
            spec_identity: spec_digest.to_string(),
            trust_epoch: self.pol.trust_epoch,
            salt: self.pol.salt.clone(),
            observable_inputs_digest: sha256_hex(obs_inputs.as_bytes()),
            run_id: run_id.to_string(),
            shard_id: "shard-0".to_string(),
            verifier_id: TEST_VERIFIER.to_string(),
            verifier_binary_digest: sha256_hex(b"oath-verifier-bin"),
            checker_id: "gotest".to_string(),
            checker_digest: sha256_hex(b"gotest-checker"),
            invocation_digest: sha256_hex(b"go test -json -count=1 ./..."),
            environment_digest: sha256_hex(b"minimal-env"),
            platform: test_platform(),
            profile: TEST_PROFILE.to_string(),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: default_tier2_props(),
            trust_domain: "ci-tier2".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: String::new(),
            toolchain_constraint: String::new(),
            proof_format: String::new(),
            oracle_independence: "protected_blackbox".to_string(),
            independent_observer: true,
            complete: true,
            bounds: Counter(1),
            seed: String::new(),
            replay_status: "not_applicable".to_string(),
            observed_assumptions: None,
            permitted_assumptions: None,
            observed_axioms: None,
            permitted_axioms: None,
            domain_verdict: DomainVerdict::Pass,
            execution_error: NullableError::null(),
            design: None,
            implementation: Some(ImplOutcomePayload {
                producing_commit: cand_commit.to_string(),
                candidate_tree: tree.clone(),
                source_manifest: sm,
                tested_object_digest: sha256_hex(tree.as_bytes()),
                build_provenance_digest: String::new(),
                effective_config_digest: sha256_hex(b"cfg"),
                observable_git_inputs: None,
                expected_scope: Some(expected),
                observed_cases: Some(obs),
                case_claim_links: None,
            }),
        }
    }

    pub fn sign_statement_dsse(
        &self,
        stmt: &InTotoStatement,
        ns: &str,
        signer: &SignerIdentity,
        priv_key: &SigningKey,
    ) -> DSSEEnvelope {
        sign_statement(stmt, ns, &signer.key_id, priv_key).expect("sign_statement")
    }

    pub fn make_view(&self, base_commit: &str, reg_rev: &str) -> AuthoritativeView {
        let raw = format!("{base_commit}|{reg_rev}|{}", self.pol.digest);
        AuthoritativeView {
            mode: "git_only".to_string(),
            base_commit: base_commit.to_string(),
            ledger_commit: String::new(),
            regression_set_revision: reg_rev.to_string(),
            regression_set_digest: String::new(),
            view_digest: sha256_hex(raw.as_bytes()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn make_approved_assignment(
        &self,
        key: AssignmentKey,
        scope: &str,
        rev: Counter,
        pred: Option<Counter>,
        event_id: &str,
        parent_spec: &str,
        new_spec: &str,
        proof: &str,
        ts: DateTime<Utc>,
    ) -> AssignmentRecord {
        AssignmentRecord {
            key,
            scope: scope.to_string(),
            revision: rev,
            predecessor_revision: pred,
            state: AssignmentState::Approved,
            actor: self.maint_id.principal.clone(),
            actor_role: "maintainer".to_string(),
            event_id: event_id.to_string(),
            parent_spec_digest: parent_spec.to_string(),
            proposal_digest: sha256_hex(format!("proposal:{new_spec}").as_bytes()),
            canonical_delta_digest: sha256_hex(
                format!("delta:{parent_spec}->{new_spec}").as_bytes(),
            ),
            effective_spec_digest: new_spec.to_string(),
            rendered_revision_hash: sha256_hex(format!("rendered:{event_id}").as_bytes()),
            authorization_proof: proof.to_string(),
            successor_revision: None,
            revoked: false,
            expires_at: None,
            recorded_at: ts,
        }
    }

    pub fn make_complete_admission_receipt(
        &self,
        base_commit: &str,
        cand_commit: &str,
        view: AuthoritativeView,
        spec_digest: &str,
    ) -> (AdmissionReceipt, String) {
        let tree_oid = run_git(&self.repo_dir, &["rev-parse", &format!("{cand_commit}^{{tree}}")]);
        let m = self.make_manifest(cand_commit);
        let inv = self.default_inventory(&["pkg/TestPublished"]);
        let obs = self.passing_obs(&["pkg/TestPublished"]);
        let rec = AdmissionReceipt {
            schema_version: SCHEMA_VERSION_ADMISSION.to_string(),
            project_id: TEST_PROJECT_ID.to_string(),
            target_ref: TEST_TARGET_REF.to_string(),
            base_commit: base_commit.to_string(),
            candidate_commit: cand_commit.to_string(),
            candidate_tree: tree_oid,
            source_manifest_digest: m.digest,
            view,
            active_policy_digest: self.pol.digest.clone(),
            proposed_policy_digest: self.pol.digest.clone(),
            expected_spec_digest: spec_digest.to_string(),
            actual_spec_digest: spec_digest.to_string(),
            spec_lineage_digest: String::new(),
            trust_epoch: self.pol.trust_epoch,
            required_signers: Some(vec![self.verifier_id.principal.clone()]),
            assignment_snapshot: AssignmentSnapshot {
                snapshot_id: "snap-pub".to_string(),
                authoritative_lookup: true,
                authoritative_absent: true,
                assignments: None,
            },
            required_profiles: Some(vec![TEST_PROFILE.to_string()]),
            required_verifiers: Some(vec![TEST_VERIFIER.to_string()]),
            expected_inventory: inv.clone(),
            observed_cases: Some(obs),
            next_inventory: inv,
            sealed_group_ids: Some(vec![TEST_GROUP.to_string()]),
            sealed_run_ids: Some(vec!["run-pub-1".to_string()]),
            design_evidence_digests: None,
            impl_evidence_digests: Some(vec![sha256_hex(
                format!("impl-ev-{cand_commit}").as_bytes(),
            )]),
            approval_refs: None,
            waiver_refs: None,
            revocation_check_digest: String::new(),
            expires_at: None,
            status: GateStatus::Eligible,
            issued_at: self.now,
        };
        let digest = sha256_canonical(&rec);
        (rec, digest)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn base_gate_input(
        &self,
        base_commit: &str,
        cand_commit: &str,
        spec_digest: &str,
        manifest: SourceManifest,
        diff: Vec<GitDiffEntry>,
        inv: Inventory,
        out: VerifierOutcome,
    ) -> GateInput {
        let exp_obs = out.observable_inputs_digest.clone();
        let run_id = out.run_id.clone();
        let mut verified_signers = HashMap::new();
        verified_signers.insert(run_id, self.verifier_id.clone());
        GateInput {
            mode: DeploymentMode::Enforced,
            scope: "gate".to_string(),
            project_id: TEST_PROJECT_ID.to_string(),
            target_ref: TEST_TARGET_REF.to_string(),
            base_commit: base_commit.to_string(),
            candidate_commit: cand_commit.to_string(),
            live_head_commit: String::new(),
            view: self.make_view(base_commit, ""),
            live_view_digest: String::new(),
            policy: Some(self.pol.clone()),
            proposed_policy: None,
            proposed_policy_digest: self.pol.digest.clone(),
            parent_spec_digest: spec_digest.to_string(),
            candidate_spec_digest: spec_digest.to_string(),
            detached_spec_digest: String::new(),
            expected_observable_digest: exp_obs,
            source_manifest: Some(manifest),
            diff,
            assignment_snapshot: AssignmentSnapshot {
                snapshot_id: "snap-1".to_string(),
                authoritative_lookup: true,
                authoritative_absent: true,
                assignments: None,
            },
            accepted_inventory: inv,
            signed_requirements: Inventory::default(),
            authorized_renames: BTreeMap::new(),
            authorized_retires: BTreeMap::new(),
            approved_additions: Vec::new(),
            oracle_controls: vec![OracleControl {
                oracle_id: "oracle-core".to_string(),
                good_witness_passed: true,
                good_witness_error: String::new(),
                bad_variant_passed: false,
                bad_variant_fail_reason: "wrong_output".to_string(),
                expected_fail_reason: "wrong_output".to_string(),
                bad_variant_error: String::new(),
                premises_satisfiable: true,
                empty_domain_approved: false,
                exposed_to_agent: false,
                is_held_out: false,
            }],
            verifier_outcomes: vec![Some(out)],
            verified_signers,
            configured_required_signers: vec![
                self.verifier_id.principal.clone(),
                self.maint_id.principal.clone(),
            ],
            waivers: Vec::new(),
            verified_waiver_signers: HashMap::new(),
            consumed_waiver_ids: HashSet::new(),
            platform: test_platform(),
            cross_job_import_used: false,
            cross_job_provenance_ok: false,
            selective_reuse_used: false,
            selective_reuse_proven: false,
            now: self.now,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn make_valid_waiver(
        &self,
        base_commit: &str,
        cand_commit: &str,
        tree_oid: &str,
        diff_digest: &str,
        old_spec: &str,
        new_spec: &str,
        controls: Vec<String>,
    ) -> Waiver {
        let exp = self.now + Duration::hours(1);
        Waiver {
            schema_version: SCHEMA_VERSION_WAIVER.to_string(),
            waiver_id: format!("waiver-{}", &cand_commit[..8]),
            project_id: TEST_PROJECT_ID.to_string(),
            target_ref: TEST_TARGET_REF.to_string(),
            base_commit: base_commit.to_string(),
            candidate_commit: cand_commit.to_string(),
            tree_digest: tree_oid.to_string(),
            diff_digest: diff_digest.to_string(),
            old_policy_digest: self.pol.digest.clone(),
            new_policy_digest: self.pol.digest.clone(),
            old_spec_digest: old_spec.to_string(),
            new_spec_digest: new_spec.to_string(),
            affected_cases: None,
            affected_controls: if controls.is_empty() {
                None
            } else {
                Some(controls)
            },
            permitted_change: "scoped_control_update".to_string(),
            reason: "approved test control update".to_string(),
            signer_id: self.maint_id.principal.clone(),
            signer_role: "maintainer".to_string(),
            personal_proof_ref: "sshsig:alice-personal-001".to_string(),
            quorum_signers: Some(vec![self.maint_id.principal.clone()]),
            expires_at: Some(exp),
            one_use: true,
            distinct_from_meaning: true,
        }
    }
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
    let p = Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        mode: "B2".to_string(),
        strict_mode: false,
        trust_epoch: Counter(1),
        salt: TEST_SALT.to_string(),
        spec_root_prefixes: Some(vec![
            ".oath/spec-chain".to_string(),
            ".oath/policy.json".to_string(),
            ".oath/allowed_signers".to_string(),
            ".oath/revocations".to_string(),
        ]),
        evidence_prefixes: Some(vec![
            ".oath/evidence".to_string(),
            ".oath/receipts".to_string(),
            ".oath/audit".to_string(),
        ]),
        allow_submodules: false,
        allow_lfs: false,
        allow_multi_assignment: false,
        allow_cross_job_import: false,
        allow_selective_reuse: false,
        default_profile: TEST_PROFILE.to_string(),
        required_profiles: Some(vec![TEST_PROFILE.to_string()]),
        required_verifiers: Some(vec![TEST_VERIFIER.to_string()]),
        hard_floors: AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier2 as i32,
            require_verified_tier2: true,
            oracle_independence: "protected_blackbox".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            min_bound: Counter(1),
            replay_required: false,
            ..Default::default()
        },
        default_new_case_floor: AssuranceDimensions {
            min_isolation_tier: IsolationTier::Tier2 as i32,
            require_verified_tier2: true,
            oracle_independence: "protected_blackbox".to_string(),
            evidence_kind: "go_test_json".to_string(),
            coverage_mode: "enumerated".to_string(),
            min_bound: Counter(1),
            ..Default::default()
        },
        allowed_env_vars: None,
        pre_declared_platform_map: None,
        control_patterns: None,
        required_review_quorum: Counter(1),
        require_personal_sig: true,
        max_infra_retries: Counter(2),
        global_worker_budget: Counter(8),
        allow_solo_maintainer: false,
        digest: String::new(),
    };
    let raw = serde_json::to_vec(&p).expect("marshal default policy");
    parse_policy(&raw).expect("parse_policy")
}

pub fn compute_spec_digest_from_manifest(pol: &Policy, m: Option<&SourceManifest>) -> String {
    let mut entries: Vec<(String, String, String, String)> = Vec::new();
    if let Some(m) = m {
        for ent in &m.entries {
            let Ok(raw_path) = BASE64.decode(&ent.path_base64) else {
                continue;
            };
            let rel = String::from_utf8_lossy(&raw_path);
            if classify_zone(Some(pol), &rel) == Zone::SpecRoot {
                entries.push((
                    ent.path_base64.clone(),
                    ent.git_mode.clone(),
                    ent.object_type.clone(),
                    ent.sha256.clone(),
                ));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut h = Sha256::new();
    h.update(b"oath.spec-digest/v1\n");
    for (p, gm, ot, sha) in entries {
        h.update(format!("{p}\t{gm}\t{ot}\t{sha}\n").as_bytes());
    }
    hex::encode(h.finalize())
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
        .unwrap_or_else(|e| panic!("spawn git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout={}\nstderr={}",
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

pub fn commit_tree_with_parent(dir: &Path, tree_oid: &str, parent_oid: &str, msg: &str) -> String {
    if parent_oid.is_empty() {
        run_git(dir, &["commit-tree", tree_oid, "-m", msg])
    } else {
        run_git(dir, &["commit-tree", tree_oid, "-p", parent_oid, "-m", msg])
    }
}

pub fn assert_gate_status(out: &GateOutput, want_status: GateStatus, want_reason: &str) {
    assert_eq!(
        out.status, want_status,
        "gate status={:?} reason={:?}, want status={:?} reason={:?} (findings={:?})",
        out.status, out.reason_code, want_status, want_reason, out.findings
    );
    if !want_reason.is_empty() {
        assert_eq!(
            out.reason_code, want_reason,
            "gate reason={:?}, want {:?} (status={:?} findings={:?})",
            out.reason_code, want_reason, out.status, out.findings
        );
    }
    if out.status == GateStatus::Eligible {
        assert!(
            out.receipt.is_some() && out.evaluation.is_none(),
            "eligible output must have receipt=Some and evaluation=None"
        );
    } else {
        assert!(
            out.receipt.is_none() && out.evaluation.is_some(),
            "non-eligible output ({:?}) must have receipt=None and evaluation=Some",
            out.status
        );
    }
}
