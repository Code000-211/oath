mod contract_phase_helpers;
mod contract_registry;

use chrono::{Duration, TimeZone, Utc};
use contract_phase_helpers::{
    commit_files, default_policy, default_tier2_props, from_json, init_git_repo,
    make_observed_case, make_signed_admission_receipt_env, run_git, sha256_bytes, sha256_str,
    test_platform, write_file, TEST_GROUP, TEST_PROFILE, TEST_PROJECT_ID, TEST_SALT,
    TEST_TARGET_REF,
};
use git_core::GitSession;
use oath_core::enrollment::{
    compute_regression_set_digest, verify_and_bind_regression_pointer, RegressionCaseEntry,
    RegressionSetPointer, SCHEMA_VERSION_REGRESSION_SET,
};
use oath_core::types::{
    AssignmentKey, AssignmentRecord, AssignmentSnapshot, AssignmentState, AuthoritativeView,
    CaseOutcomeStatus, Counter, DomainVerdict, GateStatus, ImplOutcomePayload, InTotoStatement,
    InTotoSubject, Inventory, InventoryCase, IsolationTier, NullableError,
    RunResult, SignerIdentity, SourceManifest, SubjectKind, VerifierOutcome,
    IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_PROVENANCE, PREDICATE_TYPE_SPEC_CHANGE,
    PREDICATE_TYPE_VERIFIER_OUTCOME, REASON_CONTROL_CHANGE_UNAPPROVED,
    SCHEMA_VERSION_SOURCE_MANIFEST, SCHEMA_VERSION_VERIFIER_OUTCOME, SSHSIG_NAMESPACE_ADMISSION,
    SSHSIG_NAMESPACE_APPROVAL, SSHSIG_NAMESPACE_PROVENANCE, SSHSIG_NAMESPACE_SPEC,
    SSHSIG_NAMESPACE_VERIFIER,
};
use oath_evidence::{
    generate_ed25519_keypair, parse_openssh_public_key, sign_sshsig, sign_statement,
    validate_verifier_outcome,
};
use oath_gate::review::compose::{
    compose_assignments, composition_rule_payload, compute_default_combined_spec_digest,
    CompositionRule,
};
use oath_gate::review::handoff::assignment_approval_payload;
use oath_publish::attempt::{AttemptError, CaptureOptions, CheckpointManager, DerivedIndex};
use oath_publish::forge::{
    AtomicPushPublisher, AtomicPushRequest, ForgejoClient, GitHubClient,
};
use oath_publish::speculation::{
    monotonic_proof_digest, stack_domain_digest, Engine, EngineConfig, MonotonicProof,
    SpeculationError, StackedTransition,
};
use oath_publish::swarmwriter::{
    Coordinator, CoordinatorConfig, FinalizeRequest, SwarmStatus, WitnessRecord, WitnessStore,
};
use oath_runner::execution::{
    DependencyGraph, IndependentGroup, IndependentPair, MultiGroupConfig, MultiGroupExecutor,
    ReuseGroup, SelectiveReuseDecider, SelectiveReuseInput,
};
use oath_runner::provenance::{
    build_provenance_statement, verify_cross_job_import, ArchiveMember, ImportVerifyRequest,
    ProducerMapping, ProvenanceRecord, SCHEMA_VERSION_PROVENANCE,
};
use oath_runner::result_cache::{
    LookupOptions, ResultCache, ResultCacheKey, RESULT_CACHE_KEY_SCHEMA,
};
use oath_verifier::sandbox::{AttestConfig, RunConfig, Tier2Launcher};
use oath_verifier::tier3::{ControllerConfig, HeldOutController, HiddenCase};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration as StdDuration, Instant};
use tempfile::TempDir;

// R34: 10 predeclared independent groups, 1 proven infra fault repeats ONLY that 1 group
// in full retaining 9 valid groups, never stitches partial attempts, never retries domain failure.
#[test]
fn test_r34_multi_group_executor_partial_retry_isolation() {
    let execu = MultiGroupExecutor::new(MultiGroupConfig {
        project_id: TEST_PROJECT_ID.to_string(),
        max_workers: 4,
        max_total_infra_retries: 2,
        max_retries_per_group: 1,
        ..Default::default()
    })
    .expect("MultiGroupExecutor::new");

    let groups: Vec<IndependentGroup> = (0..10)
        .map(|i| IndependentGroup {
            id: format!("g-{:02}", i + 1),
            profile: TEST_PROFILE.to_string(),
            purpose: "unit".to_string(),
            effective_input_digest: sha256_str(&format!("in-{:02}", i + 1)),
            ..Default::default()
        })
        .collect();

    let calls: Arc<Mutex<BTreeMap<String, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let calls_cl = Arc::clone(&calls);
    let rep = execu
        .run(&groups, move |g, run_id, _att| {
            let n = {
                let mut m = calls_cl.lock().unwrap();
                let e = m.entry(g.id.clone()).or_insert(0);
                *e += 1;
                *e
            };
            let mk_rr = |verdict: DomainVerdict,
                         infra_fault: bool,
                         infra_reason: &str,
                         exec_err: NullableError,
                         closed: bool,
                         case_id: &str,
                         case_status: CaseOutcomeStatus| RunResult {
                run_id: run_id.to_string(),
                exit_code: 0,
                timed_out: false,
                stream_truncated: false,
                stream_closed_cleanly: closed,
                infra_fault,
                infra_fault_reason: infra_reason.to_string(),
                environment_digest: String::new(),
                invocation_digest: String::new(),
                command_digest: String::new(),
                raw_stdout: Vec::new(),
                raw_stderr: Vec::new(),
                observed_cases: vec![make_observed_case(case_id, "", "", case_status, "")],
                case_claim_links: Vec::new(),
                unmapped_claims: Vec::new(),
                execution_error: exec_err,
                domain_verdict: verdict,
            };
            if g.id == "g-04" && n == 1 {
                return Ok(Some(mk_rr(
                    DomainVerdict::Unknown,
                    true,
                    "transient_oom_host",
                    NullableError::some("transient_oom_host"),
                    false,
                    &format!("{}::partial", g.id),
                    CaseOutcomeStatus::Pass,
                )));
            }
            Ok(Some(mk_rr(
                DomainVerdict::Pass,
                false,
                "",
                NullableError::null(),
                true,
                &format!("{}::full", g.id),
                CaseOutcomeStatus::Pass,
            )))
        })
        .expect("execu.run");
    assert!(rep.all_passed);
    assert_eq!(rep.retained_groups.len(), 9);
    assert_eq!(rep.retried_groups, vec!["g-04".to_string()]);
    let g4_cases = &rep.groups["g-04"].observed_cases;
    assert!(g4_cases.len() == 1 && g4_cases[0].id == "g-04::full");

    // Domain failure MUST NEVER be retried.
    let dom_exec = MultiGroupExecutor::new(MultiGroupConfig {
        project_id: TEST_PROJECT_ID.to_string(),
        max_workers: 2,
        max_total_infra_retries: 2,
        max_retries_per_group: 1,
        ..Default::default()
    })
    .expect("MultiGroupExecutor::new dom");
    let dom_calls = Arc::new(AtomicI32::new(0));
    let dc = Arc::clone(&dom_calls);
    let dom_rep = dom_exec
        .run(&groups[..1], move |_g, run_id, _att| {
            dc.fetch_add(1, Ordering::SeqCst);
            Ok(Some(RunResult {
                run_id: run_id.to_string(),
                exit_code: 0,
                timed_out: false,
                stream_truncated: false,
                stream_closed_cleanly: true,
                infra_fault: false,
                infra_fault_reason: String::new(),
                environment_digest: String::new(),
                invocation_digest: String::new(),
                command_digest: String::new(),
                raw_stdout: Vec::new(),
                raw_stderr: Vec::new(),
                observed_cases: vec![make_observed_case(
                    "dom_fail",
                    "",
                    "",
                    CaseOutcomeStatus::Fail,
                    "",
                )],
                case_claim_links: Vec::new(),
                unmapped_claims: Vec::new(),
                execution_error: NullableError::null(),
                domain_verdict: DomainVerdict::Fail,
            }))
        })
        .expect("dom_exec.run");
    assert!(!dom_rep.all_passed && dom_calls.load(Ordering::SeqCst) == 1);

    contract_registry::record_scenario(
        "R34",
        "10 independent groups with 1 infra fault retries only that group in full retaining 9 valid groups, never stitches partial results, and never retries domain failure",
    );
}

// R35: Uncertain independence widens to recheck both groups; proven independent unchanged group reused.
#[test]
fn test_r35_selective_reuse_widening() {
    let dec = SelectiveReuseDecider::new();
    let mut pol = default_policy();
    pol.allow_selective_reuse = true;
    let mut deps: DependencyGraph = BTreeMap::new();
    deps.insert("subj-a".to_string(), vec!["dep-a".to_string()]);
    deps.insert("subj-b".to_string(), vec!["dep-b".to_string()]);
    deps.insert("subj-c".to_string(), vec!["dep-c".to_string()]);

    let input = SelectiveReuseInput {
        policy: Some(pol),
        old_deps: deps.clone(),
        new_deps: deps,
        changed_subjects: vec!["subj-a".to_string()],
        changed_deps: Vec::new(),
        groups: vec![
            ReuseGroup {
                id: "G_A".to_string(),
                subjects: vec!["subj-a".to_string()],
                direct_deps: vec!["dep-a".to_string()],
            },
            ReuseGroup {
                id: "G_B".to_string(),
                subjects: vec!["subj-b".to_string()],
                direct_deps: vec!["dep-b".to_string()],
            },
            ReuseGroup {
                id: "G_C".to_string(),
                subjects: vec!["subj-c".to_string()],
                direct_deps: vec!["dep-c".to_string()],
            },
        ],
        proven_independent_pairs: vec![
            IndependentPair {
                group_a: "G_A".to_string(),
                group_b: "G_C".to_string(),
                proof_digest: sha256_str("proof-ac"),
            },
            IndependentPair {
                group_a: "G_B".to_string(),
                group_b: "G_C".to_string(),
                proof_digest: sha256_str("proof-bc"),
            },
        ],
    };
    let plan = dec.decide(&input).expect("decide");
    assert!(plan.decisions["G_A"].must_recheck && plan.decisions["G_B"].must_recheck);
    assert!(plan.decisions["G_C"].can_reuse && !plan.decisions["G_C"].must_recheck);

    contract_registry::record_scenario(
        "R35",
        "uncertain independence widens recheck to both groups while proven independent unchanged group is reused",
    );
}

// R61: Real Git checkpoint via private GIT_INDEX_FILE, deletes, symlinks, unusual paths,
// concurrent edit detection, lock contention fallback, and derived index deletion + clean rebuild.
#[test]
fn test_r61_attempt_checkpoints_and_derived_index_rebuild() {
    let repo_dir = TempDir::new().expect("repo tempdir");
    let repo = repo_dir.path();
    init_git_repo(repo);
    let base_oid = commit_files(
        repo,
        "base",
        &[("keep.txt", "keep\n"), ("delete.txt", "remove me\n")],
    );

    let idx_dir = TempDir::new().expect("idx tempdir");
    let idx_path = idx_dir.path().join("derived_index.json");
    let idx = Arc::new(DerivedIndex::new(&idx_path, StdDuration::from_millis(200)).expect("DerivedIndex"));
    let mgr = CheckpointManager::new(repo, Some(Arc::clone(&idx))).expect("CheckpointManager");

    let index_path = repo.join(".git").join("index");
    let index_before = fs::read(&index_path).expect("read .git/index before");

    fs::remove_file(repo.join("delete.txt")).expect("remove delete.txt");
    symlink("keep.txt", repo.join("link_to_keep")).expect("symlink");
    let unusual = "dir with spaces/file'quote.txt";
    write_file(repo, unusual, b"unusual content\n");

    let rec = mgr
        .capture("ws-1", &base_oid, CaptureOptions::default())
        .expect("capture");
    assert!(!rec.commit_oid.is_empty());

    let index_after = fs::read(&index_path).expect("read .git/index after");
    assert_eq!(index_before, index_after, ".git/index mutated during capture");

    let ls_tree = run_git(repo, &["ls-tree", "-r", &rec.commit_oid]);
    assert!(!ls_tree.contains("\tdelete.txt"), "deleted file present:\n{ls_tree}");
    assert!(
        ls_tree.contains("120000 blob ") && ls_tree.contains("\tlink_to_keep"),
        "symlink missing:\n{ls_tree}"
    );
    assert!(
        ls_tree.contains(unusual) || ls_tree.contains("file'quote.txt"),
        "unusual path missing:\n{ls_tree}"
    );
    let want_sym_hex = sha256_bytes(b"keep.txt");
    let sym_ent = rec
        .entries
        .iter()
        .find(|e| e.path == "link_to_keep")
        .expect("link_to_keep entry");
    assert!(sym_ent.kind == "symlink" && sym_ent.content_sha256 == want_sym_hex);

    // Delete derived index DB completely and rebuild cleanly from Git refs.
    fs::remove_file(&idx_path).expect("remove derived index");
    let rebuilt = mgr.rebuild_index().expect("rebuild_index");
    assert!(rebuilt >= 1);
    let refs_list = mgr.list_from_refs("ws-1").expect("list_from_refs");
    assert!(refs_list.len() == 1 && refs_list[0].commit_oid == rec.commit_oid);

    // Verify run_with_index_closed closes index during callback.
    let closed_inside = mgr
        .run_with_index_closed(|| Ok::<bool, AttemptError>(idx.is_closed()))
        .expect("run_with_index_closed");
    assert!(closed_inside);

    // Flock lock-contention fallback.
    let contend_dir = TempDir::new().expect("contend tempdir");
    let contend_idx = Arc::new(
        DerivedIndex::new(
            contend_dir.path().join("contended.json"),
            StdDuration::from_millis(30),
        )
        .expect("DerivedIndex contend"),
    );
    let contend_mgr =
        CheckpointManager::new(repo, Some(Arc::clone(&contend_idx))).expect("CheckpointManager contend");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(contend_idx.lock_path())
        .expect("open lockfile");
    lock_file.lock().expect("flock lockfile");
    let start = Instant::now();
    let contend_rec = contend_mgr
        .capture("ws-contend", &base_oid, CaptureOptions::default())
        .expect("capture under flock contention");
    let elapsed = start.elapsed();
    assert!(contend_rec.index_contended && elapsed <= StdDuration::from_secs(1));
    assert!(contend_idx.get(&contend_rec.commit_oid).expect("get").is_none());
    lock_file.unlock().expect("unlock");
    drop(lock_file);

    // Concurrent-edit detection.
    let churn_dir = repo.join("churn");
    fs::create_dir_all(&churn_dir).expect("mkdir churn");
    for i in 0..64 {
        fs::write(churn_dir.join(format!("f_{i:02}.txt")), b"init\n").expect("write churn");
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_cl = Arc::clone(&stop);
    let churn_dir_cl = churn_dir.clone();
    let churn_handle = thread::spawn(move || {
        let mut iter = 0usize;
        while !stop_cl.load(Ordering::Relaxed) {
            let p = churn_dir_cl.join(format!("f_{:02}.txt", iter % 64));
            let _ = fs::write(&p, format!("mut-{iter}\n"));
            iter += 1;
        }
    });
    let mut detected_concurrent = false;
    for _ in 0..200 {
        if let Err(AttemptError::ConcurrentEdit { record, .. }) =
            mgr.capture("ws-race", &base_oid, CaptureOptions::default())
        {
            assert!(record.provisional && record.concurrent_edit);
            detected_concurrent = true;
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    churn_handle.join().expect("churn join");
    assert!(detected_concurrent, "expected AttemptError::ConcurrentEdit");

    contract_registry::record_scenario(
        "R61",
        "private GIT_INDEX_FILE checkpoint preserved .git/index byte-for-byte, verified delete.txt absent and symlink target bytes hashed, handled unusual paths, detected concurrent edits, fell back under flock contention, closed index during run, and rebuilt derived index cleanly from Git refs",
    );
}

// R63: Real Git Mode C coordinated publication: two slices, pause/resume, git gc --prune=now
// pin reachability, late slice rejected, abort racing finalize serialized, collect_id persisted
// & crash-recovered, pin release ownership/state/expiry check, isolated witness writes.
#[test]
fn test_r63_swarm_writer_mode_c_coordinated_publication() {
    let repo_dir = TempDir::new().expect("repo");
    let repo = repo_dir.path();
    init_git_repo(repo);
    let base_oid = commit_files(repo, "base", &[("a.txt", "base\n")]);

    run_git(repo, &["checkout", "-b", "slice-a", &base_oid]);
    let slice_a = commit_files(repo, "slice A", &[("slice_a.txt", "a\n")]);
    run_git(repo, &["checkout", "-b", "slice-b", &base_oid]);
    let slice_b = commit_files(repo, "slice B", &[("slice_b.txt", "b\n")]);

    run_git(repo, &["checkout", "--orphan", "orphan-br"]);
    run_git(repo, &["rm", "-rf", "."]);
    let orphan_oid = commit_files(repo, "orphan", &[("orphan.txt", "x\n")]);
    let orphan_tree = run_git(repo, &["rev-parse", &format!("{orphan_oid}^{{tree}}")]);
    run_git(repo, &["checkout", "main"]);

    let (_, pub_priv, pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_line).expect("parse pub key");
    let pub_signer = SignerIdentity {
        principal: "pub-alice".to_string(),
        role: "publisher".to_string(),
        public_key: pub_line,
        key_id: pub_key_id.clone(),
        namespaces: vec![SSHSIG_NAMESPACE_ADMISSION.to_string()],
        ..Default::default()
    };

    let state_dir = TempDir::new().expect("state dir");
    let state_path = state_dir.path().join("state.json");
    let witness_path = state_dir.path().join("witness.json");
    let coord = Arc::new(
        Coordinator::with_config(CoordinatorConfig {
            repo_root: repo.to_path_buf(),
            state_path: state_path.clone(),
            witness_path: witness_path.clone(),
            allowed_signers: vec![pub_signer.clone()],
            active_trust_epoch: Counter(1),
        })
        .expect("Coordinator::with_config"),
    );

    let sw = coord
        .create_swarm("sw-1", &base_oid, "owner-1")
        .expect("create_swarm");
    coord
        .submit_slice(&sw.swarm_id, "peer-a", &slice_a, sw.repo_generation, sw.swarm_epoch)
        .expect("submit_slice A");
    coord
        .submit_slice(&sw.swarm_id, "peer-b", &slice_b, sw.repo_generation, sw.swarm_epoch)
        .expect("submit_slice B");

    let paused = coord
        .pause(&sw.swarm_id, sw.repo_generation, sw.swarm_epoch)
        .expect("pause");
    assert_eq!(paused.status, SwarmStatus::Paused);
    let gc_rep = coord.protect_from_gc(&sw.swarm_id).expect("protect_from_gc");
    assert!(gc_rep.missing_pins.is_empty() && !gc_rep.reachable_pins.is_empty());
    run_git(repo, &["gc", "--prune=now"]);
    let resumed = coord
        .resume(&sw.swarm_id, paused.repo_generation, paused.swarm_epoch)
        .expect("resume");
    assert_eq!(resumed.status, SwarmStatus::Active);

    let now = Utc::now();
    let exp = now + Duration::hours(1);
    let sample_pin_ref = resumed.pins.keys().next().cloned().expect("sample pin");
    assert!(
        coord
            .release_pin(&sw.swarm_id, &sample_pin_ref, "owner-1", exp + Duration::minutes(1))
            .is_err(),
        "release_pin must fail while swarm is active"
    );

    // Isolated lock-free witness writes succeed even while state.json.lock is held!
    let state_lock = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(format!("{}.lock", state_path.display()))
        .expect("open state lock");
    state_lock.lock().expect("flock state lock");
    let ws_direct = WitnessStore::new(&witness_path).expect("WitnessStore::new");
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let r = ws_direct.append(WitnessRecord {
            witness_id: "wit-1".to_string(),
            case_id: "T1".to_string(),
            verdict: "fail".to_string(),
            error_enum: String::new(),
            spec_ref: String::new(),
            origin_tier: IsolationTier::Tier2,
            tainted: false,
            hidden: false,
            finding: None,
            recorded_at: now,
        });
        let _ = tx.send(r);
    });
    rx.recv_timeout(StdDuration::from_millis(500))
        .expect("WitnessStore::append blocked on state lock")
        .expect("WitnessStore::append failed");
    state_lock.unlock().expect("unlock state lock");
    drop(state_lock);
    assert_eq!(coord.list_witnesses().expect("list_witnesses").len(), 1);

    // prepare_collect freezes swarm; late slice rejected.
    let collect_id = coord
        .prepare_collect(&sw.swarm_id, resumed.repo_generation, resumed.swarm_epoch)
        .expect("prepare_collect");
    assert!(!collect_id.is_empty());
    assert!(coord
        .submit_slice(
            &sw.swarm_id,
            "peer-late",
            &slice_b,
            resumed.repo_generation,
            resumed.swarm_epoch
        )
        .is_err());

    let cand_tree = run_git(repo, &["rev-parse", &format!("{slice_a}^{{tree}}")]);
    let (valid_env, _, valid_digest) = make_signed_admission_receipt_env(
        &base_oid,
        &slice_a,
        &cand_tree,
        "pkg::TestOne",
        now,
        Some(exp),
        &pub_key_id,
        &pub_priv,
    );

    // Negative fencing checks.
    assert!(coord
        .finalize(FinalizeRequest {
            swarm_id: &sw.swarm_id,
            target_ref: TEST_TARGET_REF,
            expected_gen: Counter(resumed.repo_generation.0 + 1),
            expected_epoch: resumed.swarm_epoch,
            collect_id: &collect_id,
            receipt_envelope: Some(&valid_env),
            expected_receipt_digest: &valid_digest,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
        .is_err());
    assert!(coord
        .finalize(FinalizeRequest {
            swarm_id: &sw.swarm_id,
            target_ref: TEST_TARGET_REF,
            expected_gen: resumed.repo_generation,
            expected_epoch: Counter(resumed.swarm_epoch.0 + 1),
            collect_id: &collect_id,
            receipt_envelope: Some(&valid_env),
            expected_receipt_digest: &valid_digest,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
        .is_err());
    assert!(coord
        .finalize(FinalizeRequest {
            swarm_id: &sw.swarm_id,
            target_ref: TEST_TARGET_REF,
            expected_gen: resumed.repo_generation,
            expected_epoch: resumed.swarm_epoch,
            collect_id: "wrong-collect-id",
            receipt_envelope: Some(&valid_env),
            expected_receipt_digest: &valid_digest,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
        .is_err());

    // Expired receipt & orphan commit rejected.
    let (exp_env, _, exp_digest) = make_signed_admission_receipt_env(
        &base_oid,
        &slice_a,
        &cand_tree,
        "pkg::TestOne",
        now,
        Some(now - Duration::minutes(1)),
        &pub_key_id,
        &pub_priv,
    );
    assert!(coord
        .finalize(FinalizeRequest {
            swarm_id: &sw.swarm_id,
            target_ref: TEST_TARGET_REF,
            expected_gen: resumed.repo_generation,
            expected_epoch: resumed.swarm_epoch,
            collect_id: &collect_id,
            receipt_envelope: Some(&exp_env),
            expected_receipt_digest: &exp_digest,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
        .is_err());
    let (orph_env, _, orph_digest) = make_signed_admission_receipt_env(
        &base_oid,
        &orphan_oid,
        &orphan_tree,
        "pkg::TestOne",
        now,
        Some(exp),
        &pub_key_id,
        &pub_priv,
    );
    assert!(coord
        .finalize(FinalizeRequest {
            swarm_id: &sw.swarm_id,
            target_ref: TEST_TARGET_REF,
            expected_gen: resumed.repo_generation,
            expected_epoch: resumed.swarm_epoch,
            collect_id: &collect_id,
            receipt_envelope: Some(&orph_env),
            expected_receipt_digest: &orph_digest,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
        .is_err());

    // Concurrent Abort vs Finalize race with start barrier.
    let barrier = Arc::new(Barrier::new(2));
    let c1 = Arc::clone(&coord);
    let b1 = Arc::clone(&barrier);
    let sw_id1 = sw.swarm_id.clone();
    let h_abort = thread::spawn(move || {
        b1.wait();
        c1.abort(
            &sw_id1,
            resumed.repo_generation,
            resumed.swarm_epoch,
            "race-abort",
            Some(exp),
        )
    });
    let c2 = Arc::clone(&coord);
    let b2 = Arc::clone(&barrier);
    let sw_id2 = sw.swarm_id.clone();
    let cid2 = collect_id.clone();
    let env2 = valid_env;
    let dig2 = valid_digest;
    let h_fin = thread::spawn(move || {
        b2.wait();
        c2.finalize(FinalizeRequest {
            swarm_id: &sw_id2,
            target_ref: TEST_TARGET_REF,
            expected_gen: resumed.repo_generation,
            expected_epoch: resumed.swarm_epoch,
            collect_id: &cid2,
            receipt_envelope: Some(&env2),
            expected_receipt_digest: &dig2,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
    });
    let abort_res = h_abort.join().expect("abort join");
    let fin_res = h_fin.join().expect("fin join");
    assert_ne!(
        abort_res.is_ok(),
        fin_res.is_ok(),
        "expected exactly one winner between Abort and Finalize: abort={abort_res:?} fin={fin_res:?}"
    );
    if let Ok(pub_rec) = fin_res {
        assert_eq!(pub_rec.collect_id, collect_id);
        assert_eq!(run_git(repo, &["rev-parse", TEST_TARGET_REF]), slice_a);
    } else {
        assert_eq!(run_git(repo, &["rev-parse", TEST_TARGET_REF]), base_oid);
    }

    // Pin release checks.
    assert!(coord
        .release_pin(&sw.swarm_id, &sample_pin_ref, "attacker", exp + Duration::minutes(1))
        .is_err());
    assert!(coord
        .release_pin(&sw.swarm_id, &sample_pin_ref, "owner-1", now)
        .is_err());
    coord
        .release_pin(&sw.swarm_id, &sample_pin_ref, "owner-1", exp + Duration::minutes(1))
        .expect("owner release_pin after terminal + expiry");

    // Crash recovery via recover_derived_state + idempotent finalize.
    let crash_repo_dir = TempDir::new().expect("crash repo");
    let crash_repo = crash_repo_dir.path();
    init_git_repo(crash_repo);
    let c_base = commit_files(crash_repo, "base", &[("x.txt", "0\n")]);
    run_git(crash_repo, &["checkout", "-b", "crash-slice", &c_base]);
    let c_cand = commit_files(crash_repo, "cand", &[("x.txt", "1\n")]);
    let c_tree = run_git(crash_repo, &["rev-parse", &format!("{c_cand}^{{tree}}")]);
    run_git(crash_repo, &["checkout", "main"]);

    let crash_state_path = state_dir.path().join("crash_state.json");
    let crash_witness_path = state_dir.path().join("crash_witness.json");
    let crash_coord = Coordinator::with_config(CoordinatorConfig {
        repo_root: crash_repo.to_path_buf(),
        state_path: crash_state_path.clone(),
        witness_path: crash_witness_path,
        allowed_signers: vec![pub_signer],
        active_trust_epoch: Counter(1),
    })
    .expect("crash Coordinator");
    let c_sw = crash_coord
        .create_swarm("sw-crash", &c_base, "owner-1")
        .expect("create_swarm crash");
    crash_coord
        .submit_slice(&c_sw.swarm_id, "peer-a", &c_cand, c_sw.repo_generation, c_sw.swarm_epoch)
        .expect("submit_slice crash");
    let c_collect = crash_coord
        .prepare_collect(&c_sw.swarm_id, c_sw.repo_generation, c_sw.swarm_epoch)
        .expect("prepare_collect crash");
    let (c_env, _, c_digest) = make_signed_admission_receipt_env(
        &c_base,
        &c_cand,
        &c_tree,
        "pkg::TestOne",
        now,
        Some(exp),
        &pub_key_id,
        &pub_priv,
    );
    crash_coord
        .finalize(FinalizeRequest {
            swarm_id: &c_sw.swarm_id,
            target_ref: TEST_TARGET_REF,
            expected_gen: c_sw.repo_generation,
            expected_epoch: c_sw.swarm_epoch,
            collect_id: &c_collect,
            receipt_envelope: Some(&c_env),
            expected_receipt_digest: &c_digest,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
        .expect("crash_coord finalize");

    let mut raw_state: serde_json::Value =
        serde_json::from_slice(&fs::read(&crash_state_path).expect("read crash state"))
            .expect("parse crash state");
    raw_state["swarms"][&c_sw.swarm_id]["status"] = serde_json::json!("collecting");
    raw_state["swarms"][&c_sw.swarm_id]["active_collect_id"] = serde_json::json!(&c_collect);
    raw_state["published_by_collect_id"][&c_collect]["state"] =
        serde_json::json!("pending_ref_update");
    fs::write(&crash_state_path, serde_json::to_vec(&raw_state).unwrap())
        .expect("write simulated crash state");

    let replayed_pub = crash_coord
        .finalize(FinalizeRequest {
            swarm_id: &c_sw.swarm_id,
            target_ref: TEST_TARGET_REF,
            expected_gen: c_sw.repo_generation,
            expected_epoch: c_sw.swarm_epoch,
            collect_id: &c_collect,
            receipt_envelope: Some(&c_env),
            expected_receipt_digest: &c_digest,
            pin_expires_at: Some(exp),
            now: Some(now),
        })
        .expect("idempotent finalize recovery");
    assert_eq!(replayed_pub.state, "published");

    raw_state["published_by_collect_id"][&c_collect]["state"] =
        serde_json::json!("pending_ref_update");
    raw_state["swarms"][&c_sw.swarm_id]["status"] = serde_json::json!("collecting");
    fs::write(&crash_state_path, serde_json::to_vec(&raw_state).unwrap())
        .expect("write simulated crash state 2");
    let rec_rep = crash_coord
        .recover_derived_state(TEST_TARGET_REF)
        .expect("recover_derived_state");
    assert!(
        rec_rep.verified_records == 1
            && rec_rep.recovered_swarms == vec![c_sw.swarm_id.clone()]
    );
    let got = crash_coord
        .get_published_by_collect_id(&c_collect)
        .expect("get_published_by_collect_id")
        .expect("record present");
    assert_eq!(got.state, "published");

    contract_registry::record_scenario(
        "R63",
        "real Git Mode C two-slice swarm, pause/resume, gc --prune=now pin reachability, concurrent lock-free WitnessStore::append, gen/epoch/collect_id fencing, expired/orphan receipt rejection, concurrent Abort vs Finalize race, release_pin state/expiry/owner checks, and recover_derived_state + finalize crash recovery verified",
    );
}

// R64: Real Git bounded speculation: add-then-remove across S1->S2, suffix invalidation,
// ordered publication + landed tree match, monotonic bisection vs non-monotonic refusal.
#[test]
fn test_r64_speculation_add_remove_suffix_and_bisection() {
    let repo_dir = TempDir::new().expect("repo");
    let repo = repo_dir.path();
    init_git_repo(repo);
    let base_oid = commit_files(repo, "B", &[("src.go", "package main\nfunc main(){}\n")]);
    run_git(repo, &["checkout", "--detach", &base_oid]);
    let c1 = commit_files(repo, "C1", &[("src.go", "package main\n// s1\nfunc main(){}\n")]);
    let t1 = run_git(repo, &["rev-parse", "HEAD^{tree}"]);
    let c2 = commit_files(repo, "C2", &[("src.go", "package main\n// s2\nfunc main(){}\n")]);
    let t2 = run_git(repo, &["rev-parse", "HEAD^{tree}"]);
    let c3 = commit_files(repo, "C3", &[("src.go", "package main\n// s3\nfunc main(){}\n")]);
    let t3 = run_git(repo, &["rev-parse", "HEAD^{tree}"]);
    run_git(repo, &["checkout", "--detach", &base_oid]);
    let wf_commit = commit_files(
        repo,
        "touch ci workflow",
        &[(".github/workflows/ci.yml", "name: evil\n")],
    );
    let wf_tree = run_git(repo, &["rev-parse", "HEAD^{tree}"]);
    run_git(repo, &["checkout", "main"]);

    let (_, pub_priv, pub_line) = generate_ed25519_keypair();
    let (_, pub_key_id) = parse_openssh_public_key(&pub_line).expect("parse pub");
    let pub_signer = SignerIdentity {
        principal: "pub-spec".to_string(),
        role: "publisher".to_string(),
        public_key: pub_line,
        key_id: pub_key_id.clone(),
        namespaces: vec![SSHSIG_NAMESPACE_ADMISSION.to_string()],
        ..Default::default()
    };
    let (_, ver_priv, ver_line) = generate_ed25519_keypair();
    let (_, ver_key_id) = parse_openssh_public_key(&ver_line).expect("parse ver");
    let ver_signer = SignerIdentity {
        principal: "ver-spec".to_string(),
        role: "verifier".to_string(),
        public_key: ver_line,
        key_id: ver_key_id.clone(),
        namespaces: vec![SSHSIG_NAMESPACE_SPEC.to_string()],
        ..Default::default()
    };

    let now = Utc.with_ymd_and_hms(2027, 2, 1, 12, 0, 0).unwrap();
    let exp = now + Duration::hours(1);
    let gp = GitSession::open(repo).expect("GitSession::open");
    let eng = Engine::with_config(EngineConfig {
        git: gp,
        allowed_signers: vec![pub_signer, ver_signer.clone()],
        active_trust_epoch: Counter(1),
        now_fn: Some(Arc::new(move || now)),
    });

    let mut pol = default_policy();
    pol.hard_floors.min_isolation_tier = 1;
    pol.hard_floors.require_verified_tier2 = false;
    pol.default_new_case_floor.min_isolation_tier = 1;
    pol.default_new_case_floor.require_verified_tier2 = false;

    let plat = test_platform();
    let make_inv_case = |id: &str| -> InventoryCase {
        from_json(serde_json::json!({
            "id": id,
            "suite": "pkg",
            "leaf": id,
            "purpose": "unit",
            "profile": TEST_PROFILE,
            "platform_rule": { "required_platforms": [plat] },
            "commitment": pol.hard_floors
        }))
    };
    let make_pass = |id: &str| make_observed_case(id, "pkg", "unit", CaseOutcomeStatus::Pass, &plat);

    let init_inv = Inventory {
        cases: vec![make_inv_case("T_BASE")],
        ..Default::default()
    };
    let (e1, r1, _) = make_signed_admission_receipt_env(
        &base_oid, &c1, &t1, "T_BASE", now, Some(exp), &pub_key_id, &pub_priv,
    );
    let (e2, r2, _) = make_signed_admission_receipt_env(
        &c1, &c2, &t2, "T_BASE", now, Some(exp), &pub_key_id, &pub_priv,
    );
    let (e3, r3, _) = make_signed_admission_receipt_env(
        &c2, &c3, &t3, "T_BASE", now, Some(exp), &pub_key_id, &pub_priv,
    );
    let mut stack = vec![
        StackedTransition {
            id: "S1".to_string(),
            base_commit: base_oid.clone(),
            candidate_commit: c1.clone(),
            candidate_tree: t1,
            policy: pol.clone(),
            platform: plat.clone(),
            signed_requirements: Inventory::default(),
            authorized_renames: BTreeMap::new(),
            authorized_retires: BTreeMap::new(),
            approved_additions: vec![make_inv_case("T_TEMP")],
            observed_cases: vec![make_pass("T_BASE"), make_pass("T_TEMP")],
            observed_by_candidate: false,
            receipt: Some(r1),
            receipt_envelope: Some(e1),
            revision: 0,
        },
        StackedTransition {
            id: "S2".to_string(),
            base_commit: c1,
            candidate_commit: c2.clone(),
            candidate_tree: t2,
            policy: pol.clone(),
            platform: plat.clone(),
            signed_requirements: Inventory::default(),
            authorized_renames: BTreeMap::new(),
            authorized_retires: BTreeMap::new(),
            approved_additions: Vec::new(),
            observed_cases: vec![make_pass("T_BASE")],
            observed_by_candidate: false,
            receipt: Some(r2),
            receipt_envelope: Some(e2),
            revision: 0,
        },
        StackedTransition {
            id: "S3".to_string(),
            base_commit: c2,
            candidate_commit: c3,
            candidate_tree: t3,
            policy: pol.clone(),
            platform: plat.clone(),
            signed_requirements: Inventory::default(),
            authorized_renames: BTreeMap::new(),
            authorized_retires: BTreeMap::new(),
            approved_additions: Vec::new(),
            observed_cases: vec![make_pass("T_BASE"), make_pass("T_TEMP")],
            observed_by_candidate: false,
            receipt: Some(r3),
            receipt_envelope: Some(e3),
            revision: 0,
        },
    ];

    let (results, cache_map) = eng
        .evaluate_stack(&init_inv, &stack, None)
        .expect("evaluate_stack");
    assert!(results[0].passed && !results[1].passed);

    stack[1].observed_cases = vec![make_pass("T_BASE"), make_pass("T_TEMP")];
    let (results2, _) = eng
        .evaluate_stack(&init_inv, &stack, Some(&cache_map))
        .expect("evaluate_stack 2");
    assert!(results2[0].passed && results2[1].passed && results2[2].passed);
    assert!(!results2[0].recomputed, "expected S1 reused");
    assert!(
        results2[1].recomputed && results2[2].recomputed && results2[2].invalidated_by == "S2"
    );

    // ChangeClassReviewRequired (.github/workflows/ci.yml) MUST be rejected!
    let (wf_env, wf_rec, _) = make_signed_admission_receipt_env(
        &base_oid, &wf_commit, &wf_tree, "T_BASE", now, Some(exp), &pub_key_id, &pub_priv,
    );
    let (wf_res, _) = eng
        .evaluate_stack(
            &init_inv,
            &[StackedTransition {
                id: "S-wf".to_string(),
                base_commit: base_oid.clone(),
                candidate_commit: wf_commit,
                candidate_tree: wf_tree,
                policy: pol,
                platform: plat.clone(),
                signed_requirements: Inventory::default(),
                authorized_renames: BTreeMap::new(),
                authorized_retires: BTreeMap::new(),
                approved_additions: Vec::new(),
                observed_cases: vec![make_pass("T_BASE")],
                observed_by_candidate: false,
                receipt: Some(wf_rec),
                receipt_envelope: Some(wf_env),
                revision: 0,
            }],
            None,
        )
        .expect("evaluate_stack workflow");
    assert!(
        !wf_res[0].passed && wf_res[0].reason_code == REASON_CONTROL_CHANGE_UNAPPROVED
    );

    // Landed tree mismatch rejection in publish_ordered!
    let mut bad_results = results2.clone();
    bad_results[0].candidate_tree = "f".repeat(40);
    let (_, bad_pub_err) =
        eng.publish_ordered(TEST_TARGET_REF, &base_oid, &bad_results, &stack);
    assert!(bad_pub_err.is_err());

    let (pub_res, pub_err) = eng.publish_ordered(TEST_TARGET_REF, &base_oid, &results2, &stack);
    pub_err.expect("publish_ordered");
    assert_eq!(pub_res.published_ids.len(), 3);

    // Non-monotonic bisection refused without signed proof.
    let err = eng
        .bisect_failure(
            &init_inv,
            &stack,
            Some(|prefix: &[StackedTransition]| {
                Ok((
                    prefix.len() == 2,
                    Some(oath_publish::speculation::TransitionEvalResult {
                        id: prefix.last().unwrap().id.clone(),
                        index: prefix.len() - 1,
                        base_commit: String::new(),
                        candidate_commit: String::new(),
                        candidate_tree: String::new(),
                        diff_class: None,
                        inventory_result: None,
                        input_inventory_digest: String::new(),
                        next_inventory_digest: String::new(),
                        effective_key: String::new(),
                        passed: false,
                        recomputed: false,
                        invalidated_by: String::new(),
                        reason_code: String::new(),
                        findings: Vec::new(),
                    }),
                ))
            }),
            None,
        )
        .expect_err("expected MonotonicProofRequired");
    assert!(matches!(err, SpeculationError::MonotonicProofRequired { .. }));

    // Signed monotonic proof enables bisection.
    let dom_digest = stack_domain_digest(&stack).expect("stack_domain_digest");
    let mut mono_proof = MonotonicProof {
        verified_monotonic: true,
        proof_id: "mono-1".to_string(),
        method: "prefix_closure".to_string(),
        domain_digest: dom_digest,
        attested_by: ver_signer.principal,
        key_id: ver_key_id,
        signature_pem: String::new(),
    };
    let proof_digest = monotonic_proof_digest(&mono_proof).expect("monotonic_proof_digest");
    let sig_pem = sign_sshsig(&ver_priv, SSHSIG_NAMESPACE_SPEC, proof_digest.as_bytes())
        .expect("sign_sshsig mono_proof");
    mono_proof.signature_pem = String::from_utf8(sig_pem).expect("utf8 pem");

    let b_res = eng
        .bisect_failure(
            &init_inv,
            &stack,
            Some(|prefix: &[StackedTransition]| {
                Ok((
                    prefix.len() >= 2,
                    Some(oath_publish::speculation::TransitionEvalResult {
                        id: prefix.last().unwrap().id.clone(),
                        index: prefix.len() - 1,
                        base_commit: String::new(),
                        candidate_commit: String::new(),
                        candidate_tree: String::new(),
                        diff_class: None,
                        inventory_result: None,
                        input_inventory_digest: String::new(),
                        next_inventory_digest: String::new(),
                        effective_key: String::new(),
                        passed: false,
                        recomputed: false,
                        invalidated_by: String::new(),
                        reason_code: String::new(),
                        findings: Vec::new(),
                    }),
                ))
            }),
            Some(&mono_proof),
        )
        .expect("monotonic bisect_failure");
    assert!(b_res.used_bisection && b_res.first_failing_index == Some(1));

    contract_registry::record_scenario(
        "R64",
        "real Git 3-step speculation catches add-then-remove across S1->S2, reuses S1 while recomputing S2+S3 (invalidated_by=S2), rejects ChangeClassReviewRequired and tree mismatch, publishes ordered DSSE-verified commits, refuses non-monotonic bisection without proof, and allows signed monotonic proof bisection",
    );
}

// --- R03 Opt-in Tier 3 HeldOutController ---
#[test]
fn test_r03_tier3_held_out_controller() {
    let cand_dir = TempDir::new().expect("cand");
    let suite_dir = TempDir::new().expect("suite");
    let ctrl = HeldOutController::new(
        ControllerConfig {
            suite_dir: suite_dir.path().to_string_lossy().to_string(),
            candidate_workspace: cand_dir.path().to_string_lossy().to_string(),
            cold_start: true,
            immutable_base_digest: sha256_str("base-img"),
            ..Default::default()
        },
        vec![
            HiddenCase {
                id: "H1".to_string(),
                prompt: "sort [3,1,2]".to_string(),
                expected_answer: "[1,2,3]".to_string(),
                domain: String::new(),
                platform: String::new(),
            },
            HiddenCase {
                id: "H2".to_string(),
                prompt: "sort [2,2,1]".to_string(),
                expected_answer: "[1,2,2]".to_string(),
                domain: String::new(),
                platform: String::new(),
            },
        ],
    )
    .expect("HeldOutController::new");
    ctrl.mark_exposed_to_agent("H1");
    let inter = ctrl
        .next_interaction("sess-1")
        .expect("next_interaction")
        .expect("expected H2");
    assert_eq!(inter.case_id, "H2");
    ctrl.submit_response("sess-1", "H2", "[1,2,2]")
        .expect("submit_response H2");
    let sum = ctrl.summary();
    assert!(sum.excluded_exposed == 1 && sum.evaluated_hidden == 1);

    // Symlinked parent dir on save_exposure_ledger rejected (P0-30).
    let sym_base = TempDir::new().expect("sym base");
    let sym_parent = sym_base.path().join("sym_parent");
    symlink(suite_dir.path(), &sym_parent).expect("symlink parent");
    assert!(ctrl
        .save_exposure_ledger(sym_parent.join("exposure.json"))
        .is_err());

    // Symlinked suite_dir resolving to candidate_workspace rejected.
    let sym_to_cand = sym_base.path().join("suite_to_cand");
    symlink(cand_dir.path(), &sym_to_cand).expect("symlink to cand");
    assert!(HeldOutController::new(
        ControllerConfig {
            suite_dir: sym_to_cand.to_string_lossy().to_string(),
            candidate_workspace: cand_dir.path().to_string_lossy().to_string(),
            cold_start: true,
            immutable_base_digest: sha256_str("base-img"),
            ..Default::default()
        },
        vec![HiddenCase {
            id: "H1".to_string(),
            prompt: "p".to_string(),
            expected_answer: "a".to_string(),
            domain: String::new(),
            platform: String::new(),
        }],
    )
    .is_err());

    contract_registry::record_scenario(
        "R03",
        "opt-in Tier 3 HeldOutController enforces cold-start, one-at-a-time interaction, excludes tainted/exposed case, and rejects symlinked-parent exposure ledger & overlapping suite_dir",
    );
}

// --- R10 Opt-in External Signed Regression Pointer ---
#[test]
fn test_r10_external_regression_pointer() {
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let exp = now + Duration::hours(1);
    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let (_, key_id) = parse_openssh_public_key(&pub_line).expect("parse pub");
    let signer = SignerIdentity {
        principal: "alice".to_string(),
        role: "maintainer".to_string(),
        public_key: pub_line,
        key_id: key_id.clone(),
        namespaces: vec![SSHSIG_NAMESPACE_SPEC.to_string()],
        ..Default::default()
    };
    let cases = vec![RegressionCaseEntry {
        case_id: "REG-1".to_string(),
        confirmed: true,
        confirmed_by: "alice".to_string(),
        confirmation_evidence_digest: sha256_str("repro-1"),
        ..Default::default()
    }];
    let set_digest = compute_regression_set_digest(&cases).expect("digest");
    let ptr = RegressionSetPointer {
        schema_version: SCHEMA_VERSION_REGRESSION_SET.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        target_ref: TEST_TARGET_REF.to_string(),
        revision: Counter(1),
        set_digest: set_digest.clone(),
        cases,
        published_at: now - Duration::minutes(1),
        expires_at: Some(exp),
    };
    let raw_ptr = serde_json::to_string(&ptr).expect("json");
    let mut sub_digest = BTreeMap::new();
    sub_digest.insert("sha256".to_string(), set_digest);
    let env = sign_statement(
        &InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: "regression-set".to_string(),
                digest: sub_digest,
            }],
            predicate_type: PREDICATE_TYPE_SPEC_CHANGE.to_string(),
            predicate: serde_json::value::RawValue::from_string(raw_ptr).unwrap(),
        },
        SSHSIG_NAMESPACE_SPEC,
        &key_id,
        &priv_key,
    )
    .expect("sign");

    let base_view = AuthoritativeView {
        mode: "git_only".to_string(),
        base_commit: "1111111111111111111111111111111111111111".to_string(),
        ledger_commit: "2222222222222222222222222222222222222222".to_string(),
        view_digest: sha256_str("v0"),
        ..Default::default()
    };
    let verifier = contract_phase_helpers::EvidenceEnvelopeVerifier;
    let bound = verify_and_bind_regression_pointer(
        Some(&env),
        &verifier,
        std::slice::from_ref(&signer),
        &base_view,
        TEST_PROJECT_ID,
        TEST_TARGET_REF,
        Some(now),
    )
    .expect("verify_and_bind_regression_pointer");
    assert!(
        bound.view.view_digest != base_view.view_digest
            && bound.view.base_commit == base_view.base_commit
    );

    // Cross-project mismatch rejected.
    assert!(verify_and_bind_regression_pointer(
        Some(&env),
        &verifier,
        std::slice::from_ref(&signer),
        &base_view,
        "other-project",
        TEST_TARGET_REF,
        Some(now),
    )
    .is_err());

    // Same-revision equivocation rejected.
    let cases_eq = vec![RegressionCaseEntry {
        case_id: "REG-2".to_string(),
        confirmed: true,
        confirmed_by: "alice".to_string(),
        confirmation_evidence_digest: sha256_str("repro-2"),
        ..Default::default()
    }];
    let set_digest_eq = compute_regression_set_digest(&cases_eq).expect("digest eq");
    let mut ptr_eq = ptr;
    ptr_eq.set_digest = set_digest_eq.clone();
    ptr_eq.cases = cases_eq;
    let mut sub_digest_eq = BTreeMap::new();
    sub_digest_eq.insert("sha256".to_string(), set_digest_eq);
    let env_eq = sign_statement(
        &InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: "regression-set".to_string(),
                digest: sub_digest_eq,
            }],
            predicate_type: PREDICATE_TYPE_SPEC_CHANGE.to_string(),
            predicate: serde_json::value::RawValue::from_string(
                serde_json::to_string(&ptr_eq).unwrap(),
            )
            .unwrap(),
        },
        SSHSIG_NAMESPACE_SPEC,
        &key_id,
        &priv_key,
    )
    .expect("sign eq");
    assert!(verify_and_bind_regression_pointer(
        Some(&env_eq),
        &verifier,
        &[signer],
        &bound.view,
        TEST_PROJECT_ID,
        TEST_TARGET_REF,
        Some(now),
    )
    .is_err());

    contract_registry::record_scenario(
        "R10",
        "opt-in external signed regression pointer binds expectedProjectID/expectedTargetRef, updates view_digest at same B, and rejects cross-project & same-revision equivocation",
    );
}

// --- R31 Opt-in Cross-Job Signed Provenance Import ---
#[test]
fn test_r31_cross_job_signed_provenance_import() {
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let exp = now + Duration::hours(1);
    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let (_, key_id) = parse_openssh_public_key(&pub_line).expect("parse pub");
    let signer = SignerIdentity {
        principal: "builder".to_string(),
        role: "verifier".to_string(),
        public_key: pub_line,
        key_id: key_id.clone(),
        namespaces: vec![SSHSIG_NAMESPACE_PROVENANCE.to_string()],
        ..Default::default()
    };
    let artifact = b"compiled-bin-v1";
    let manifest = vec![ArchiveMember {
        path: "bin/app".to_string(),
        mode: "0755".to_string(),
        size: Counter(artifact.len() as u64),
        sha256: sha256_bytes(artifact),
        symlink_target: String::new(),
    }];
    let rec = ProvenanceRecord {
        schema_version: SCHEMA_VERSION_PROVENANCE.to_string(),
        producer_id: "ci-builder".to_string(),
        standard_claim: String::new(),
        project_id: TEST_PROJECT_ID.to_string(),
        profile: TEST_PROFILE.to_string(),
        purpose: "ci-gate".to_string(),
        artifact_name: "app.tar".to_string(),
        artifact_sha256: sha256_bytes(artifact),
        artifact_size: Counter(artifact.len() as u64),
        build_inputs_digest: sha256_str("in"),
        invocation_digest: sha256_str("inv"),
        environment_digest: sha256_str("env"),
        actual_isolation_tier: IsolationTier::Tier2,
        actual_isolation_props: default_tier2_props(),
        trust_domain: "verifier".to_string(),
        immutable_base_layer: false,
        human_signed: false,
        archive_manifest: manifest.clone(),
        issued_at: now - Duration::minutes(1),
        expires_at: Some(exp),
    };
    let stmt = build_provenance_statement(&rec).expect("build_provenance_statement");
    let env = sign_statement(&stmt, SSHSIG_NAMESPACE_PROVENANCE, &key_id, &priv_key)
        .expect("sign provenance");

    let mut pol = default_policy();
    pol.allow_selective_reuse = true;
    pol.allow_cross_job_import = true;
    let imp_req = ImportVerifyRequest {
        policy: Some(pol),
        project_id: TEST_PROJECT_ID.to_string(),
        profile: TEST_PROFILE.to_string(),
        purpose: "ci-gate".to_string(),
        required_tier: IsolationTier::Tier2,
        required_trust_domain: "verifier".to_string(),
        allowed_signers: vec![signer],
        now: Some(now),
        expected_build_inputs_digest: rec.build_inputs_digest.clone(),
        expected_invocation_digest: rec.invocation_digest.clone(),
        expected_environment_digest: rec.environment_digest.clone(),
        producer_mappings: vec![ProducerMapping {
            producer_id: "ci-builder".to_string(),
            schema_format: "oath.provenance/v1".to_string(),
            allowed_namespace: SSHSIG_NAMESPACE_PROVENANCE.to_string(),
            authorized_roles: vec!["verifier".to_string()],
            authorized_key_ids: vec![key_id.clone()],
            build_inputs_field: "build_inputs_digest".to_string(),
            invocation_field: "invocation_digest".to_string(),
            environment_field: "environment_digest".to_string(),
            isolation_tier_field: "actual_isolation_tier".to_string(),
            trust_domain_field: "trust_domain".to_string(),
            archive_manifest_field: "archive_manifest".to_string(),
            machine_verified: true,
        }],
        ..Default::default()
    };
    let got = verify_cross_job_import(Some(&env), artifact, &manifest, &imp_req)
        .expect("verify_cross_job_import");
    assert_eq!(got.artifact_sha256, rec.artifact_sha256);

    // Chained dir-prefix symlink escape rejected!
    let evil_manifest = vec![
        ArchiveMember {
            path: "a/d1".to_string(),
            mode: "120000".to_string(),
            size: Counter(2),
            sha256: sha256_str(".."),
            symlink_target: "..".to_string(),
        },
        ArchiveMember {
            path: "a/d2".to_string(),
            mode: "120000".to_string(),
            size: Counter(5),
            sha256: sha256_str("d1/.."),
            symlink_target: "d1/..".to_string(),
        },
    ];
    let mut evil_rec = rec;
    evil_rec.archive_manifest = evil_manifest.clone();
    let evil_stmt = build_provenance_statement(&evil_rec).expect("build evil provenance");
    let evil_env = sign_statement(&evil_stmt, SSHSIG_NAMESPACE_PROVENANCE, &key_id, &priv_key)
        .expect("sign evil");
    assert!(verify_cross_job_import(Some(&evil_env), artifact, &evil_manifest, &imp_req).is_err());

    assert_eq!(PREDICATE_TYPE_PROVENANCE, stmt.predicate_type);

    contract_registry::record_scenario(
        "R31",
        "opt-in cross-job signed provenance import uses build_provenance_statement (PredicateTypeProvenance/SSHSIGNamespaceProvenance), checks expected digests, and rejects chained dir-prefix symlink escape",
    );
}

// --- R40 Opt-in Multi-Assignment Composition ---
#[test]
fn test_r40_multi_assignment_composition() {
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let exp = now + Duration::hours(1);
    let (_, approver_priv, approver_pub) = generate_ed25519_keypair();
    let (_, approver_key_id) = parse_openssh_public_key(&approver_pub).expect("parse pub");
    let approver = SignerIdentity {
        principal: "alice".to_string(),
        role: "maintainer".to_string(),
        public_key: approver_pub,
        key_id: approver_key_id,
        namespaces: vec![SSHSIG_NAMESPACE_APPROVAL.to_string()],
        ..Default::default()
    };
    let mut pol = default_policy();
    pol.allow_selective_reuse = true;
    pol.allow_multi_assignment = true;

    let mk = |id: &str, scope: &str| {
        let mut rec: AssignmentRecord = from_json(serde_json::json!({
            "key": {
                "project_id": TEST_PROJECT_ID,
                "target_ref": TEST_TARGET_REF,
                "provider": "github",
                "change_id": id
            },
            "scope": scope,
            "revision": "1",
            "state": "approved",
            "actor": "alice",
            "actor_role": "maintainer",
            "event_id": format!("ev-{id}"),
            "parent_spec_digest": "parent",
            "proposal_digest": format!("prop-{id}"),
            "canonical_delta_digest": format!("delta-{id}"),
            "effective_spec_digest": format!("eff-{id}"),
            "rendered_revision_hash": format!("render-{id}"),
            "recorded_at": now.to_rfc3339(),
            "expires_at": exp.to_rfc3339()
        }));
        let msg = assignment_approval_payload(&rec).expect("assignment_approval_payload");
        let sig = sign_sshsig(&approver_priv, SSHSIG_NAMESPACE_APPROVAL, &msg).expect("sign");
        rec.authorization_proof = String::from_utf8(sig).expect("utf8");
        rec
    };
    let _ = (
        std::marker::PhantomData::<AssignmentKey>,
        std::marker::PhantomData::<AssignmentState>,
    );

    let a1 = mk("pr-1", "spec/auth");
    let a2 = mk("pr-2", "spec/billing");
    let combined = compute_default_combined_spec_digest("parent", &[a1.clone(), a2.clone()]);
    let snap = AssignmentSnapshot {
        snapshot_id: "s1".to_string(),
        authoritative_lookup: true,
        assignments: Some(vec![a2, a1]),
        ..Default::default()
    };
    let res = compose_assignments(
        Some(&pol),
        &snap,
        "parent",
        &combined,
        "",
        &CompositionRule {
            allow_disjoint_parallel: true,
            expected_assignment_ids: vec!["pr-1".to_string(), "pr-2".to_string()],
            allowed_signers: vec![approver.clone()],
            ..Default::default()
        },
        now,
    )
    .expect("compose_assignments disjoint");
    assert!(
        res.status == GateStatus::Eligible && res.spec_approved && res.approval_refs.len() == 2
    );

    // Omission rejected.
    let om = compose_assignments(
        Some(&pol),
        &snap,
        "parent",
        &combined,
        "",
        &CompositionRule {
            allow_disjoint_parallel: true,
            expected_assignment_ids: vec![
                "pr-1".to_string(),
                "pr-2".to_string(),
                "pr-3".to_string(),
            ],
            allowed_signers: vec![approver.clone()],
            ..Default::default()
        },
        now,
    );
    assert!(om.is_err() || om.unwrap().status != GateStatus::Eligible);

    // Scope traversal rejected.
    let trav_snap = AssignmentSnapshot {
        snapshot_id: "s-trav".to_string(),
        authoritative_lookup: true,
        assignments: Some(vec![
            mk("pr-1", "spec/core"),
            mk("pr-2", "spec/other/../core"),
        ]),
        ..Default::default()
    };
    let trav = compose_assignments(
        Some(&pol),
        &trav_snap,
        "parent",
        &combined,
        "",
        &CompositionRule {
            allow_disjoint_parallel: true,
            allowed_signers: vec![approver.clone()],
            ..Default::default()
        },
        now,
    );
    assert!(trav.is_err() || trav.unwrap().status == GateStatus::PolicyViolation);

    // Overlapping scopes require signed rule_authorization_proof.
    let o1 = mk("pr-1", "spec/core");
    let o2 = mk("pr-2", "spec/core/rules");
    let ov_snap = AssignmentSnapshot {
        snapshot_id: "s-ov".to_string(),
        authoritative_lookup: true,
        assignments: Some(vec![o1.clone(), o2.clone()]),
        ..Default::default()
    };
    let ov_combined = compute_default_combined_spec_digest("parent", &[o2, o1]);
    let mut ov_rule = CompositionRule {
        allow_disjoint_parallel: false,
        expected_assignment_ids: vec!["pr-1".to_string(), "pr-2".to_string()],
        ordered_change_ids: vec!["pr-2".to_string(), "pr-1".to_string()],
        authorized_combined_spec_digest: ov_combined.clone(),
        allowed_signers: vec![approver],
        compute_combined_spec_digest: Some(Arc::new(compute_default_combined_spec_digest)),
        ..Default::default()
    };
    let u_res = compose_assignments(Some(&pol), &ov_snap, "parent", &ov_combined, "", &ov_rule, now);
    assert!(u_res.is_err() || u_res.unwrap().status == GateStatus::PolicyViolation);

    ov_rule.rule_actor = "alice".to_string();
    ov_rule.rule_actor_role = "maintainer".to_string();
    let rule_msg = composition_rule_payload("parent", &ov_rule).expect("composition_rule_payload");
    let rule_sig = sign_sshsig(&approver_priv, SSHSIG_NAMESPACE_APPROVAL, &rule_msg).expect("sign");
    ov_rule.rule_authorization_proof = String::from_utf8(rule_sig).expect("utf8");
    let s_res = compose_assignments(Some(&pol), &ov_snap, "parent", &ov_combined, "", &ov_rule, now)
        .expect("compose_assignments signed overlap");
    assert_eq!(s_res.status, GateStatus::Eligible);

    contract_registry::record_scenario(
        "R40",
        "opt-in multi-assignment composition verifies real SSHSIG AuthorizationProof, signed RuleAuthorizationProof for overlaps, and rejects omissions & spec/other/../core traversal",
    );
}

// --- R62 Opt-in Phase 4 General Signed Result Cache ---
#[test]
fn test_r62_general_signed_result_cache() {
    let now = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let (_, key_id) = parse_openssh_public_key(&pub_line).expect("parse pub");
    let signer = SignerIdentity {
        principal: "ci".to_string(),
        role: "verifier".to_string(),
        public_key: pub_line,
        key_id: key_id.clone(),
        namespaces: vec![SSHSIG_NAMESPACE_VERIFIER.to_string()],
        ..Default::default()
    };
    let rc_dir = TempDir::new().expect("rc tempdir");
    let rc = ResultCache::new(rc_dir.path(), false, true).expect("ResultCache::new");

    let mut extra = BTreeMap::new();
    extra.insert("k".to_string(), "v".to_string());
    let mut key = ResultCacheKey {
        schema: RESULT_CACHE_KEY_SCHEMA.to_string(),
        salt: TEST_SALT.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        trust_domain: "verifier".to_string(),
        trust_epoch: Counter(1),
        actual_tier: IsolationTier::Tier2,
        subject_kind: SubjectKind::Implementation,
        manifest_digest: sha256_str("m"),
        observable_inputs_digest: String::new(),
        checked_subject_digest: sha256_str("s"),
        obligation_revision: "rev-1".to_string(),
        purpose: "unit".to_string(),
        group_scope_digest: sha256_str("g"),
        dependency_manifest_digest: sha256_str("d"),
        applicable_policy_digest: sha256_str("p"),
        applicable_spec_identity: "spec-1".to_string(),
        required_inventory_scope_digest: sha256_str("i"),
        discovery_rule_digest: sha256_str("dr"),
        verifier_id: "v".to_string(),
        verifier_binary_digest: sha256_str("vb"),
        checker_digest: sha256_str("cb"),
        invocation_digest: sha256_str("iv"),
        environment_digest: sha256_str("ev"),
        platform: test_platform(),
        profile: TEST_PROFILE.to_string(),
        isolation_requirements: "tier2".to_string(),
        replay_requirements: "none".to_string(),
        allowed_assumptions: Some(vec!["linux".to_string()]),
        bounds: Counter(10),
        seed: "s1".to_string(),
        extra_inputs: extra,
    };
    key.observable_inputs_digest = key
        .compute_observable_binding_digest()
        .expect("compute_observable_binding_digest");

    let out = VerifierOutcome {
        schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
        project_id: TEST_PROJECT_ID.to_string(),
        subject_kind: SubjectKind::Implementation,
        manifest_digest: key.manifest_digest.clone(),
        purpose: key.purpose.clone(),
        group: "g".to_string(),
        obligation_revision: key.obligation_revision.clone(),
        dependency_manifest_digest: key.dependency_manifest_digest.clone(),
        policy_digest: key.applicable_policy_digest.clone(),
        spec_identity: key.applicable_spec_identity.clone(),
        trust_epoch: key.trust_epoch,
        salt: key.salt.clone(),
        observable_inputs_digest: key.observable_inputs_digest.clone(),
        run_id: "r1".to_string(),
        shard_id: "0".to_string(),
        verifier_id: key.verifier_id.clone(),
        verifier_binary_digest: key.verifier_binary_digest.clone(),
        checker_id: "gotest".to_string(),
        checker_digest: key.checker_digest.clone(),
        invocation_digest: key.invocation_digest.clone(),
        environment_digest: key.environment_digest.clone(),
        platform: key.platform.clone(),
        profile: key.profile.clone(),
        actual_isolation_tier: IsolationTier::Tier2,
        actual_isolation_props: default_tier2_props(),
        trust_domain: key.trust_domain.clone(),
        evidence_kind: "go_test_json".to_string(),
        oracle_independence: "protected_blackbox".to_string(),
        coverage_mode: String::new(),
        toolchain_constraint: String::new(),
        proof_format: String::new(),
        independent_observer: true,
        complete: true,
        bounds: key.bounds,
        seed: key.seed.clone(),
        replay_status: "not_applicable".to_string(),
        observed_assumptions: Some(vec!["linux".to_string()]),
        permitted_assumptions: None,
        observed_axioms: None,
        permitted_axioms: None,
        domain_verdict: DomainVerdict::Pass,
        execution_error: NullableError::null(),
        design: None,
        implementation: Some(ImplOutcomePayload {
            producing_commit: "1111111111111111111111111111111111111111".to_string(),
            candidate_tree: "2222222222222222222222222222222222222222".to_string(),
            source_manifest: SourceManifest {
                schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
                commit_oid: "1111111111111111111111111111111111111111".to_string(),
                tree_oid: "2222222222222222222222222222222222222222".to_string(),
                entries: Vec::new(),
                digest: key.manifest_digest.clone(),
            },
            tested_object_digest: key.checked_subject_digest.clone(),
            effective_config_digest: sha256_str("cfg"),
            build_provenance_digest: String::new(),
            observable_git_inputs: None,
            expected_scope: Some(vec!["pkg".to_string()]),
            observed_cases: Some(vec![make_observed_case("T1", "pkg", "unit", CaseOutcomeStatus::Pass, &test_platform())]),
            case_claim_links: None,
        }),
    };
    let raw_out = serde_json::to_string(&out).expect("marshal outcome");
    let mut sub_digest = BTreeMap::new();
    sub_digest.insert("sha256".to_string(), key.manifest_digest.clone());
    let env = sign_statement(
        &InTotoStatement {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: vec![InTotoSubject {
                name: key.project_id.clone(),
                digest: sub_digest,
            }],
            predicate_type: PREDICATE_TYPE_VERIFIER_OUTCOME.to_string(),
            predicate: serde_json::value::RawValue::from_string(raw_out).unwrap(),
        },
        SSHSIG_NAMESPACE_VERIFIER,
        &key_id,
        &priv_key,
    )
    .expect("sign");

    let opts = LookupOptions {
        allowed_signers: vec![signer],
        required_roles: vec!["verifier".to_string()],
        expected_salt: key.salt.clone(),
        expected_observable_digest: key.observable_inputs_digest.clone(),
        expected_policy_digest: key.applicable_policy_digest.clone(),
        expected_spec_identity: key.applicable_spec_identity.clone(),
        expected_manifest_digest: key.manifest_digest.clone(),
        expected_trust_epoch: key.trust_epoch,
        required_tier: IsolationTier::Tier2,
        now: Some(now),
        ..Default::default()
    };
    rc.store(&key, Some(&env), &opts).expect("cache store");
    let hit = rc.lookup(&key, &opts).expect("cache lookup");
    assert!(hit.hit);

    let mut bad_epoch = opts.clone();
    bad_epoch.expected_trust_epoch = Counter(2);
    if let Ok(miss) = rc.lookup(&key, &bad_epoch) {
        assert!(!miss.hit, "trust_epoch mismatch must not hit");
    }

    let mut bad_salt = opts.clone();
    bad_salt.expected_salt = "other-salt".to_string();
    if let Ok(miss) = rc.lookup(&key, &bad_salt) {
        assert!(!miss.hit, "salt mismatch must not hit");
    }

    rc.disable();
    let miss = rc.lookup(&key, &opts).expect("lookup after disable");
    assert!(!miss.hit);

    contract_registry::record_scenario(
        "R62",
        "opt-in Phase 4 signed ResultCache binds trust_epoch & compute_observable_binding_digest, requires Complete+VerifiedTier2, re-verifies DSSE on hit, invalidates on salt/epoch change, and honors kill-switch",
    );
}

// --- Real sandbox::Tier2Launcher + forge integration ---
fn spawn_mock_forge_server() -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock forge server");
    listener
        .set_nonblocking(true)
        .expect("set nonblocking");
    let addr = listener.local_addr().expect("local_addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_cl = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_cl.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(StdDuration::from_secs(2)));
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let (status, body) = if path.contains("/repos/o/r/branches/") {
                        (
                            "200 OK",
                            r#"{"protected":true,"protection":{"required_status_checks":{"strict":true}}}"#,
                        )
                    } else if path.contains("/repos/o/r/rules/branches/") {
                        ("200 OK", r#"[]"#)
                    } else if path.ends_with("/repos/o/r") {
                        (
                            "200 OK",
                            r#"{"id":1,"name":"r","owner":{"login":"o","type":"Organization"},"default_branch":"main","allow_merge_commit":false,"allow_squash_merge":false,"allow_rebase_merge":false}"#,
                        )
                    } else if path.contains("/branch_protections/") {
                        (
                            "200 OK",
                            r#"{"branch_name":"main","enable_push":false,"enable_merge_whitelist":true}"#,
                        )
                    } else {
                        ("404 Not Found", r#"{"message":"not found"}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(StdDuration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), stop, handle)
}

#[test]
fn test_real_sandbox_tier2_and_forge_integration() {
    let (launcher, props) = Tier2Launcher::new().expect("Tier2Launcher::new");
    assert!(props.verified_tier2(), "expected verified_tier2, got {props:?}");

    let mod_repo_dir = TempDir::new().expect("mod_repo");
    let mod_repo = mod_repo_dir.path();
    init_git_repo(mod_repo);
    let commit_oid = commit_files(
        mod_repo,
        "init clean module",
        &[
            ("go.mod", "module example.com/inttest\n\ngo 1.24\n"),
            ("add.go", "package inttest\nfunc Add(a,b int) int { return a+b }\n"),
            (
                "add_test.go",
                "package inttest\nimport \"testing\"\nfunc TestAdd(t *testing.T){ if Add(1,2)!=3 { t.Fatal() } }\n",
            ),
        ],
    );

    let (_, priv_key, pub_line) = generate_ed25519_keypair();
    let (_, key_id) = parse_openssh_public_key(&pub_line).expect("parse pub");
    let (outcome, _env) = launcher
        .attest_run(&AttestConfig {
            run: RunConfig {
                project_id: TEST_PROJECT_ID.to_string(),
                run_id: "r-int-1".to_string(),
                repo_dir: mod_repo.to_path_buf(),
                commit_oid,
                packages: vec!["./...".to_string()],
                platform: test_platform(),
                profile: TEST_PROFILE.to_string(),
                purpose: "unit".to_string(),
                group: TEST_GROUP.to_string(),
                trust_domain: "verifier".to_string(),
                timeout: StdDuration::from_secs(30),
                ..Default::default()
            },
            git: None,
            allow_submodules: false,
            allow_lfs: false,
            obligation_revision: "rev-1".to_string(),
            dependency_manifest_digest: sha256_str("deps"),
            policy_digest: sha256_str("pol"),
            spec_identity: "spec-1".to_string(),
            trust_epoch: Counter(1),
            salt: TEST_SALT.to_string(),
            verifier_id: "gotest-tier2".to_string(),
            checker_id: "gotest".to_string(),
            oracle_independence: "protected_blackbox".to_string(),
            effective_config_digest: sha256_str("cfg"),
            bounds: Counter(1),
            replay_status: "not_applicable".to_string(),
            key_id,
            signing_key: priv_key,
        })
        .expect("Tier2Launcher::attest_run");
    assert!(outcome.actual_isolation_props.verified_tier2());
    let raw_out = serde_json::to_vec(&outcome).expect("marshal outcome");
    validate_verifier_outcome(&raw_out, &outcome.salt, &outcome.observable_inputs_digest)
        .expect("sandbox outcome valid");

    // Forge integration: GitHubClient, ForgejoClient, AtomicPushPublisher.
    let (base_url, stop, handle) = spawn_mock_forge_server();
    let gh = GitHubClient::new("o", "r")
        .with_base_url(&base_url)
        .with_token("tok");
    let gh_rep = gh
        .probe_repo_capabilities(TEST_TARGET_REF)
        .expect("GitHubClient::probe_repo_capabilities");
    assert_eq!(gh_rep.forge, "github");

    let fj = ForgejoClient::new(&base_url, "o", "r").with_token("tok");
    let fj_rep = fj
        .probe_capabilities(TEST_TARGET_REF)
        .expect("ForgejoClient::probe_capabilities");
    assert_eq!(fj_rep.forge, "forgejo");

    stop.store(true, Ordering::Relaxed);
    handle.join().expect("mock server join");

    // Real bare-remote AtomicPushPublisher.
    let bare_dir = TempDir::new().expect("bare");
    run_git(bare_dir.path(), &["init", "--bare", "-b", "main"]);
    let work_dir = TempDir::new().expect("work");
    let work = work_dir.path();
    init_git_repo(work);
    let b = commit_files(work, "base", &[("f.txt", "1\n")]);
    let c = commit_files(work, "cand", &[("f.txt", "2\n")]);
    run_git(
        work,
        &[
            "remote",
            "add",
            "origin",
            &format!("file://{}", bare_dir.path().display()),
        ],
    );
    run_git(work, &["push", "origin", &format!("{b}:refs/heads/main")]);
    let pub_client = AtomicPushPublisher::new(work, true);
    pub_client
        .push_atomic(&AtomicPushRequest {
            remote: "origin".to_string(),
            target_ref: TEST_TARGET_REF.to_string(),
            base_oid: b,
            cand_oid: c.clone(),
            ..Default::default()
        })
        .expect("AtomicPushPublisher::push_atomic");
    assert_eq!(
        run_git(bare_dir.path(), &["rev-parse", "refs/heads/main"]),
        c
    );
}
