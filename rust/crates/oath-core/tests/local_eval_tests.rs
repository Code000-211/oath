use chrono::{DateTime, Duration, Utc};
use oath_core::{
    accept_locally, compute_local_acceptance_digest, compute_local_decision_digest,
    evaluate_local, validate_structural_observation, ArchitectureEdgeViolation,
    ArchitectureViolationKind, BehavioralObservation, BuiltManifest, CaseOutcomeStatus,
    ChangeClass, ChangeClassificationReport, Counter, DetectorCoverageEntry, DiagnosticFinding,
    DiffClassificationResult, ExitCode, GateStatus, Inventory, InventoryCase,
    LocalAcceptanceAuthority, LocalDecisionStatus, LocalEvalInput, LocalSubject, NormalizedDiff,
    NullableError, ObservationOrigin, ObligationKind, ObligationStatus, ObservedCase, Policy,
    PolicyLoadStatus, RequiredStructuralRule, ReviewDisposition, ReviewRequirement, ReviewState,
    SourceManifest, StructuralMetricDelta, StructuralObservation, StructuralRuleKind,
    REASON_ASSIGNMENT_ADVANCED, REASON_BASELINE_UNAVAILABLE, REASON_CONTROL_CHANGE_UNAPPROVED,
    REASON_HARD_FLOOR_VIOLATION, REASON_HEAD_ADVANCED, REASON_INCOMPLETE_EXECUTION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_MISSING_EXECUTION_ERROR_FIELD,
    REASON_MISSING_INDEPENDENT_OBSERVER, REASON_OBSERVABLE_INPUTS_MISMATCH, REASON_OK,
    REASON_ORACLE_NOT_QUALIFIED, REASON_PROHIBITED_CONTROL_MUTATION,
    REASON_REQUIRED_CASE_MISSING, REASON_SPEC_ADVANCED, REASON_WAIVER_EXPIRED,
    REASON_WAIVER_INVALID, REASON_WRITER_NOT_QUALIFIED, SCHEMA_VERSION_LOCAL_ACCEPTANCE,
    SCHEMA_VERSION_LOCAL_DECISION, SCHEMA_VERSION_POLICY, SCHEMA_VERSION_SOURCE_MANIFEST,
};
use std::collections::BTreeMap;

fn fixed_now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2027-01-02T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn sample_subject() -> LocalSubject {
    LocalSubject {
        repo_id: "repo/oath-demo".to_string(),
        target_ref: "refs/heads/main".to_string(),
        base_commit: "b".repeat(40),
        candidate_commit: "c".repeat(40),
        candidate_tree: "t".repeat(40),
        source_manifest_digest: "m".repeat(64),
        selection_digest: "s".repeat(64),
        policy_digest: "p".repeat(64),
        requirements_revision: 7,
    }
}

fn sample_policy(subject: &LocalSubject) -> Policy {
    Policy {
        schema_version: SCHEMA_VERSION_POLICY.to_string(),
        project_id: subject.repo_id.clone(),
        target_ref: subject.target_ref.clone(),
        mode: "A".to_string(),
        strict_mode: false,
        trust_epoch: Counter(1),
        salt: "salt-v1".to_string(),
        spec_root_prefixes: None,
        evidence_prefixes: None,
        allow_submodules: false,
        allow_lfs: false,
        allow_multi_assignment: false,
        allow_cross_job_import: false,
        allow_selective_reuse: false,
        default_profile: "default".to_string(),
        required_profiles: None,
        required_verifiers: None,
        hard_floors: Default::default(),
        default_new_case_floor: Default::default(),
        allowed_env_vars: None,
        pre_declared_platform_map: None,
        control_patterns: None,
        required_review_quorum: Counter(1),
        require_personal_sig: false,
        max_infra_retries: Counter(1),
        global_worker_budget: Counter(4),
        allow_solo_maintainer: true,
        digest: subject.policy_digest.clone(),
    }
}

fn sample_classification(
    subject: &LocalSubject,
    class: ChangeClass,
    prohibited: Option<Vec<DiagnosticFinding>>,
) -> ChangeClassificationReport {
    ChangeClassificationReport {
        base_commit: subject.base_commit.clone(),
        base_tree: "a".repeat(40),
        candidate_commit: subject.candidate_commit.clone(),
        candidate_tree: subject.candidate_tree.clone(),
        policy_status: PolicyLoadStatus::Loaded(Box::new(sample_policy(subject))),
        manifest: BuiltManifest {
            manifest: SourceManifest {
                schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
                commit_oid: subject.candidate_commit.clone(),
                tree_oid: subject.candidate_tree.clone(),
                entries: Vec::new(),
                digest: subject.source_manifest_digest.clone(),
            },
            manifest_canonical_bytes: Vec::new(),
            manifest_digest: subject.source_manifest_digest.clone(),
            tree_content_canonical_bytes: Vec::new(),
            tree_content_digest: "d".repeat(64),
            symlink_targets: Default::default(),
        },
        diff: NormalizedDiff {
            entries: Vec::new(),
            wire_entries: Vec::new(),
            diff_canonical_bytes: Vec::new(),
            diff_digest: "f".repeat(64),
        },
        diff_provenance: git_core::DiffProvenance {
            backend: git_core::DiffBackendUsed::Native,
            fallback_reason: None,
            git_subprocesses: 0,
        },
        classification: DiffClassificationResult {
            class,
            diff_digest: "f".repeat(64),
            touched_zones: None,
            spec_paths_touched: None,
            control_paths_touched: None,
            prohibited_findings: prohibited,
            review_reasons: None,
            platform_collisions: None,
            escaping_symlinks: None,
        },
        status: match class {
            ChangeClass::Ordinary | ChangeClass::PreAuthorized => GateStatus::Eligible,
            ChangeClass::ReviewRequired => GateStatus::ReviewRequired,
            ChangeClass::PolicyViolation => GateStatus::PolicyViolation,
            ChangeClass::Inconclusive => GateStatus::Inconclusive,
        },
        reason: REASON_OK.to_string(),
        sanitized_findings: Vec::new(),
    }
}

fn inv_case(id: &str) -> InventoryCase {
    InventoryCase {
        id: id.to_string(),
        suite: "parser".to_string(),
        leaf: id.to_string(),
        profile: "default".to_string(),
        ..Default::default()
    }
}

fn obs_case(id: &str, status: CaseOutcomeStatus) -> ObservedCase {
    ObservedCase {
        id: id.to_string(),
        package: "parser".to_string(),
        test: id.to_string(),
        leaf: id.to_string(),
        purpose: String::new(),
        status,
        duration_ms: Counter(5),
        terminal_count: Counter(1),
        platform: "linux/amd64".to_string(),
        independent: true,
        event_id: format!("ev-{id}"),
        diagnostic: String::new(),
    }
}

fn behavioral_obs(
    subject: &LocalSubject,
    origin: ObservationOrigin,
    cases: Vec<ObservedCase>,
) -> BehavioralObservation {
    BehavioralObservation {
        base_commit: subject.base_commit.clone(),
        candidate_commit: subject.candidate_commit.clone(),
        candidate_tree: subject.candidate_tree.clone(),
        source_manifest_digest: subject.source_manifest_digest.clone(),
        policy_digest: subject.policy_digest.clone(),
        observer_id: "runner-qualified-1".to_string(),
        adapter_id: "cargo-nextest".to_string(),
        origin,
        complete: true,
        execution_error: NullableError::null(),
        observed_cases: cases,
        case_claim_links: Vec::new(),
        scope_summary: "parser".to_string(),
    }
}

fn structural_obs(
    subject: &LocalSubject,
    origin: ObservationOrigin,
    rules: Vec<&str>,
) -> StructuralObservation {
    StructuralObservation {
        base_commit: subject.base_commit.clone(),
        candidate_commit: subject.candidate_commit.clone(),
        candidate_tree: subject.candidate_tree.clone(),
        source_manifest_digest: subject.source_manifest_digest.clone(),
        policy_digest: subject.policy_digest.clone(),
        observer_id: "struct-verifier-1".to_string(),
        analyzer_digest: "a".repeat(64),
        origin,
        rule_ids_covered: rules.into_iter().map(String::from).collect(),
        complete: true,
        head_passes_policy: true,
        require_head_policy_pass: false,
        metric_deltas: Vec::new(),
        coverage_entries: Vec::new(),
        architecture_violations: Vec::new(),
        claim_links: Vec::new(),
        execution_error: NullableError::null(),
    }
}

fn base_input(subject: &LocalSubject) -> LocalEvalInput {
    LocalEvalInput {
        subject: subject.clone(),
        policy_status: PolicyLoadStatus::Loaded(Box::new(sample_policy(subject))),
        classification: sample_classification(subject, ChangeClass::Ordinary, None),
        accepted_inventory: Inventory {
            schema_version: "oath.inventory/v1".to_string(),
            profile: "default".to_string(),
            platform: "linux/amd64".to_string(),
            cases: vec![inv_case("parser::empty_input"), inv_case("parser::valid")],
        },
        signed_requirements: Inventory::default(),
        authorized_renames: BTreeMap::new(),
        authorized_retires: BTreeMap::new(),
        approved_additions: Vec::new(),
        target_platform: "linux/amd64".to_string(),
        required_structural_rules: vec![
            RequiredStructuralRule {
                rule_id: "complexity_guard".to_string(),
                kind: StructuralRuleKind::ComplexityRatchet,
                required_aspects: Vec::new(),
                require_raw_head_pass: false,
            },
            RequiredStructuralRule {
                rule_id: "module_boundaries".to_string(),
                kind: StructuralRuleKind::ModuleBoundaries,
                required_aspects: Vec::new(),
                require_raw_head_pass: false,
            },
        ],
        required_reviews: Vec::new(),
        behavioral_observations: vec![behavioral_obs(
            subject,
            ObservationOrigin::RegisteredQualified,
            vec![
                obs_case("parser::empty_input", CaseOutcomeStatus::Pass),
                obs_case("parser::valid", CaseOutcomeStatus::Pass),
            ],
        )],
        structural_observations: vec![structural_obs(
            subject,
            ObservationOrigin::RegisteredQualified,
            vec!["complexity_guard", "module_boundaries"],
        )],
        review_dispositions: Vec::new(),
        advisory_findings: Vec::new(),
        live_base_commit: Some(subject.base_commit.clone()),
        live_selection_digest: Some(subject.selection_digest.clone()),
        live_policy_digest: Some(subject.policy_digest.clone()),
        now: fixed_now(),
    }
}

fn valid_authority(subject: &LocalSubject) -> LocalAcceptanceAuthority {
    let now = fixed_now();
    LocalAcceptanceAuthority {
        actor: "alice@example.org".to_string(),
        selection_digest: subject.selection_digest.clone(),
        expected_revision: subject.requirements_revision,
        actual_revision: subject.requirements_revision,
        base_commit: subject.base_commit.clone(),
        candidate_commit: subject.candidate_commit.clone(),
        policy_digest: subject.policy_digest.clone(),
        expires_at: Some(now + Duration::hours(1)),
        explicitly_authorized: true,
        now,
    }
}

#[test]
fn full_passing_local_eval_and_accept_locally_never_grant_publication_authority() {
    let subject = sample_subject();
    let mut input = base_input(&subject);
    // Advisory findings are preserved separately and never poison the verdict.
    input.advisory_findings.push(DiagnosticFinding {
        reason_code: "style_note".to_string(),
        case_id: "lint".to_string(),
        path: "src/lib.rs".to_string(),
        retryable: false,
        counterexample: "consider renaming".to_string(),
    });

    let decision = evaluate_local(&input);
    assert_eq!(decision.schema_version, SCHEMA_VERSION_LOCAL_DECISION);
    assert_eq!(decision.status, LocalDecisionStatus::Verified);
    assert!(decision.verified);
    assert_eq!(decision.exit_code, ExitCode::Success);
    assert_eq!(decision.reason_code, REASON_OK);
    assert!(!decision.publication_authority);
    assert_eq!(decision.advisory_findings.len(), 1);
    assert!(decision.findings.is_empty());
    assert_eq!(
        decision.decision_digest,
        compute_local_decision_digest(&decision).unwrap()
    );

    // JSON round-trip preserves exact fields & digest.
    let json = serde_json::to_vec(&decision).unwrap();
    let decoded: oath_core::LocalDecision = serde_json::from_slice(&json).unwrap();
    assert_eq!(decoded, decision);

    let receipt = accept_locally(&decision, &valid_authority(&subject)).unwrap();
    assert_eq!(receipt.schema_version, SCHEMA_VERSION_LOCAL_ACCEPTANCE);
    assert_eq!(receipt.decision_digest, decision.decision_digest);
    assert_eq!(receipt.accepted_by, "alice@example.org");
    assert_eq!(receipt.revision, subject.requirements_revision);
    assert!(!receipt.publication_authority);
    assert_eq!(
        receipt.receipt_digest,
        compute_local_acceptance_digest(&receipt).unwrap()
    );
}

#[test]
fn complexity_ratchet_all_rows_stable_id_regression_and_expired_waiver() {
    let subject = sample_subject();
    let now = fixed_now();
    let rules = vec![RequiredStructuralRule {
        rule_id: "complexity_guard".to_string(),
        kind: StructuralRuleKind::ComplexityRatchet,
        required_aspects: Vec::new(),
        require_raw_head_pass: false,
    }];

    struct Case {
        name: &'static str,
        delta: StructuralMetricDelta,
        want: ObligationStatus,
        want_reason: &'static str,
        detail_substr: &'static str,
    }

    let cases = vec![
        Case {
            name: "5->7 limit 15 pass",
            delta: StructuralMetricDelta {
                finding_id: "f1".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_a".into(),
                baseline_value: Some(5),
                candidate_value: 7,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Passed,
            want_reason: REASON_OK,
            detail_substr: "within limit",
        },
        Case {
            name: "11->19 limit 15 fail",
            delta: StructuralMetricDelta {
                finding_id: "f2".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_b".into(),
                baseline_value: Some(11),
                candidate_value: 19,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Failed,
            want_reason: REASON_HARD_FLOOR_VIOLATION,
            detail_substr: "crossed limit",
        },
        Case {
            name: "new symbol 19 limit 15 fail",
            delta: StructuralMetricDelta {
                finding_id: "f3".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_new".into(),
                baseline_value: None,
                candidate_value: 19,
                limit: 15,
                is_new_symbol: true,
                absolute_cap: None,
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Failed,
            want_reason: REASON_HARD_FLOOR_VIOLATION,
            detail_substr: "new symbol",
        },
        Case {
            name: "32->32 limit 15 no cap pass existing debt",
            delta: StructuralMetricDelta {
                finding_id: "f4".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_legacy".into(),
                baseline_value: Some(32),
                candidate_value: 32,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Passed,
            want_reason: REASON_OK,
            detail_substr: "existing_debt",
        },
        Case {
            name: "32->21 limit 15 pass remaining debt",
            delta: StructuralMetricDelta {
                finding_id: "f5".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_improve".into(),
                baseline_value: Some(32),
                candidate_value: 21,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Passed,
            want_reason: REASON_OK,
            detail_substr: "remaining_debt",
        },
        Case {
            name: "32->38 limit 15 fail",
            delta: StructuralMetricDelta {
                finding_id: "f6".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_worse".into(),
                baseline_value: Some(32),
                candidate_value: 38,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Failed,
            want_reason: REASON_HARD_FLOOR_VIOLATION,
            detail_substr: "debt regression",
        },
        Case {
            name: "stable-ID 6->15 limit 3 fail",
            delta: StructuralMetricDelta {
                finding_id: "stable-id-same".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_stable".into(),
                baseline_value: Some(6),
                candidate_value: 15,
                limit: 3,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Failed,
            want_reason: REASON_HARD_FLOOR_VIOLATION,
            detail_substr: "stable-id-same",
        },
        Case {
            name: "32->21 absolute cap 20 fail",
            delta: StructuralMetricDelta {
                finding_id: "f_cap".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_cap".into(),
                baseline_value: Some(32),
                candidate_value: 21,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: Some(20),
                waived_by_authority: false,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Failed,
            want_reason: REASON_HARD_FLOOR_VIOLATION,
            detail_substr: "absolute cap",
        },
        Case {
            name: "expired waiver fail",
            delta: StructuralMetricDelta {
                finding_id: "f_waiv_exp".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_waiv".into(),
                baseline_value: Some(11),
                candidate_value: 19,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: true,
                waiver_expires_at: Some(now),
            },
            want: ObligationStatus::Failed,
            want_reason: REASON_WAIVER_EXPIRED,
            detail_substr: "expired waiver",
        },
        Case {
            name: "active waiver pass",
            delta: StructuralMetricDelta {
                finding_id: "f_waiv_ok".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_waiv_ok".into(),
                baseline_value: Some(11),
                candidate_value: 19,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: true,
                waiver_expires_at: Some(now + Duration::days(7)),
            },
            want: ObligationStatus::Passed,
            want_reason: REASON_OK,
            detail_substr: "waived_by_authority",
        },
        Case {
            name: "unbounded waiver without expiry fail closed",
            delta: StructuralMetricDelta {
                finding_id: "f_waiv_none".into(),
                rule_id: "complexity_guard".into(),
                symbol_or_path: "fn_waiv_none".into(),
                baseline_value: Some(11),
                candidate_value: 19,
                limit: 15,
                is_new_symbol: false,
                absolute_cap: None,
                waived_by_authority: true,
                waiver_expires_at: None,
            },
            want: ObligationStatus::Failed,
            want_reason: REASON_WAIVER_INVALID,
            detail_substr: "missing required expiration",
        },
    ];

    for tc in cases {
        let mut obs = structural_obs(
            &subject,
            ObservationOrigin::RegisteredQualified,
            vec!["complexity_guard"],
        );
        obs.metric_deltas = vec![tc.delta];
        let disps = validate_structural_observation(&subject, &obs, &rules, now);
        assert_eq!(disps.len(), 1, "case {}", tc.name);
        assert_eq!(disps[0].status, tc.want, "case {}", tc.name);
        assert_eq!(disps[0].reason_code, tc.want_reason, "case {}", tc.name);
        assert!(
            disps[0].detail.contains(tc.detail_substr),
            "case {}: {:?} missing {:?}",
            tc.name,
            disps[0].detail,
            tc.detail_substr
        );
    }
}

#[test]
fn box_to_arc_coverage_loss_is_unresolved_never_pass() {
    let subject = sample_subject();
    let mut input = base_input(&subject);
    input.required_structural_rules[0].required_aspects = vec!["send_sync_ownership".to_string()];
    input.structural_observations[0].coverage_entries.push(DetectorCoverageEntry {
        detector_id: "ownership-guard".to_string(),
        path: "src/worker.rs".to_string(),
        protected_aspect: "send_sync_ownership".to_string(),
        baseline_covered: true,
        candidate_covered: false,
        reason: "Box<T> replaced with Arc<T> excluded by detector".to_string(),
    });

    let decision = evaluate_local(&input);
    assert_eq!(decision.status, LocalDecisionStatus::Unresolved);
    assert!(!decision.verified);
    assert_eq!(decision.exit_code, ExitCode::Incomplete);
    let cov = decision
        .dispositions
        .iter()
        .find(|d| d.kind == ObligationKind::StructuralCoverage)
        .expect("coverage disposition present");
    assert_eq!(cov.status, ObligationStatus::Unresolved);
    assert_eq!(cov.reason_code, REASON_INCOMPLETE_EXECUTION);
    assert!(cov.detail.contains("coverage_loss"));
}

#[test]
fn forbidden_architecture_edge_and_cycle_fail() {
    let subject = sample_subject();
    let mut input = base_input(&subject);
    input.structural_observations[0]
        .architecture_violations
        .push(ArchitectureEdgeViolation {
            rule_id: "module_boundaries".to_string(),
            from_unit: "oath-core".to_string(),
            to_unit: "oath-publish".to_string(),
            kind: ArchitectureViolationKind::ForbiddenEdge,
            detail: "core must not depend on publish".to_string(),
        });

    let decision = evaluate_local(&input);
    assert_eq!(decision.status, LocalDecisionStatus::Failed);
    assert!(!decision.verified);
    let arch = decision
        .dispositions
        .iter()
        .find(|d| d.kind == ObligationKind::ArchitectureRule)
        .expect("architecture disposition");
    assert_eq!(arch.status, ObligationStatus::Failed);
    assert_eq!(arch.reason_code, REASON_HARD_FLOOR_VIOLATION);

    // NewCycle and VisibilityViolation also fail.
    input.structural_observations[0].architecture_violations = vec![
        ArchitectureEdgeViolation {
            rule_id: "module_boundaries".to_string(),
            from_unit: "a".to_string(),
            to_unit: "b".to_string(),
            kind: ArchitectureViolationKind::NewCycle,
            detail: "cycle introduced".to_string(),
        },
        ArchitectureEdgeViolation {
            rule_id: "module_boundaries".to_string(),
            from_unit: "c".to_string(),
            to_unit: "d".to_string(),
            kind: ArchitectureViolationKind::VisibilityViolation,
            detail: "private symbol imported".to_string(),
        },
    ];
    let d_cycle = evaluate_local(&input);
    assert_eq!(d_cycle.status, LocalDecisionStatus::Failed);
    assert_eq!(
        d_cycle
            .dispositions
            .iter()
            .filter(|d| d.kind == ObligationKind::ArchitectureRule && d.status == ObligationStatus::Failed)
            .count(),
        2
    );

    // require_raw_head_pass with head_passes_policy == false fails even with empty metric deltas.
    let mut head_input = base_input(&subject);
    head_input.required_structural_rules[0].require_raw_head_pass = true;
    head_input.structural_observations[0].head_passes_policy = false;
    let d_head = evaluate_local(&head_input);
    assert_eq!(d_head.status, LocalDecisionStatus::Failed);
    assert!(d_head
        .dispositions
        .iter()
        .any(|d| d.id.ends_with("::head_policy") && d.status == ObligationStatus::Failed));
}

#[test]
fn minimal_build_missing_structural_verifier_flips_on_external_qualified_observation() {
    let subject = sample_subject();
    let mut input = base_input(&subject);
    // Minimal build: no structural observation for complexity_guard or module_boundaries.
    input.structural_observations.clear();

    let unresolved = evaluate_local(&input);
    assert_eq!(unresolved.status, LocalDecisionStatus::Unresolved);
    assert!(!unresolved.verified);
    // Behavioral cases STILL report Passed!
    assert!(unresolved
        .dispositions
        .iter()
        .any(|d| d.id == "parser::empty_input" && d.status == ObligationStatus::Passed));
    assert!(unresolved.dispositions.iter().any(|d| {
        d.id == "complexity_guard"
            && d.status == ObligationStatus::Unresolved
            && d.reason_code == REASON_MISSING_INDEPENDENT_OBSERVER
    }));

    // Supply registered qualified passing observations -> flips to Verified.
    input.structural_observations.push(structural_obs(
        &subject,
        ObservationOrigin::RegisteredQualified,
        vec!["complexity_guard", "module_boundaries"],
    ));
    let verified = evaluate_local(&input);
    assert_eq!(verified.status, LocalDecisionStatus::Verified);
    assert!(verified.verified);

    // Supplying a failing qualified observation -> flips to Failed.
    let mut failing = structural_obs(
        &subject,
        ObservationOrigin::RegisteredQualified,
        vec!["complexity_guard", "module_boundaries"],
    );
    failing.metric_deltas.push(StructuralMetricDelta {
        finding_id: "f_fail".into(),
        rule_id: "complexity_guard".into(),
        symbol_or_path: "parse".into(),
        baseline_value: Some(11),
        candidate_value: 19,
        limit: 15,
        is_new_symbol: false,
        absolute_cap: None,
        waived_by_authority: false,
        waiver_expires_at: None,
    });
    input.structural_observations = vec![failing];
    let failed = evaluate_local(&input);
    assert_eq!(failed.status, LocalDecisionStatus::Failed);
    assert!(!failed.verified);
}

#[test]
fn substitution_attacks_unqualified_origins_and_same_tree_wrong_commit_rejected() {
    let subject = sample_subject();

    for bad_origin in [
        ObservationOrigin::EditorAdvisory,
        ObservationOrigin::UnregisteredExternal,
        ObservationOrigin::CandidateSelfReport,
    ] {
        // Structural substitution
        let mut input = base_input(&subject);
        input.structural_observations = vec![structural_obs(
            &subject,
            bad_origin,
            vec!["complexity_guard", "module_boundaries"],
        )];
        let d = evaluate_local(&input);
        assert_eq!(d.status, LocalDecisionStatus::PolicyViolation);
        assert!(!d.verified);
        assert!(d
            .dispositions
            .iter()
            .any(|x| x.reason_code == REASON_ORACLE_NOT_QUALIFIED));
        assert!(d
            .dispositions
            .iter()
            .any(|x| x.id == "complexity_guard" && x.status == ObligationStatus::Unresolved));

        // Behavioral substitution
        let mut b_input = base_input(&subject);
        b_input.behavioral_observations = vec![behavioral_obs(
            &subject,
            bad_origin,
            vec![
                obs_case("parser::empty_input", CaseOutcomeStatus::Pass),
                obs_case("parser::valid", CaseOutcomeStatus::Pass),
            ],
        )];
        let bd = evaluate_local(&b_input);
        assert_eq!(bd.status, LocalDecisionStatus::PolicyViolation);
        assert!(!bd.verified);
    }

    // Valid C1 observation presented for C2 WITH IDENTICAL candidate_tree -> rejected as Stale!
    let mut c1_obs = structural_obs(
        &subject,
        ObservationOrigin::RegisteredQualified,
        vec!["complexity_guard", "module_boundaries"],
    );
    c1_obs.candidate_commit = "1".repeat(40);
    assert_eq!(c1_obs.candidate_tree, subject.candidate_tree);
    let mut input = base_input(&subject);
    input.structural_observations = vec![c1_obs];
    let d = evaluate_local(&input);
    assert_eq!(d.status, LocalDecisionStatus::Stale);
    assert!(!d.verified);
    assert!(d
        .dispositions
        .iter()
        .any(|x| x.status == ObligationStatus::Stale && x.reason_code == REASON_HEAD_ADVANCED));

    // Missing explicit execution_error field -> rejected as PolicyViolation.
    let mut no_err = structural_obs(
        &subject,
        ObservationOrigin::RegisteredQualified,
        vec!["complexity_guard", "module_boundaries"],
    );
    no_err.execution_error = NullableError::absent();
    let mut e_input = base_input(&subject);
    e_input.structural_observations = vec![no_err];
    let ed = evaluate_local(&e_input);
    assert_eq!(ed.status, LocalDecisionStatus::PolicyViolation);
    assert!(ed
        .dispositions
        .iter()
        .any(|x| x.reason_code == REASON_MISSING_EXECUTION_ERROR_FIELD));
}

#[test]
fn missing_or_malformed_policy_never_passes_even_with_empty_obligations() {
    let subject = sample_subject();
    let mut input = base_input(&subject);
    input.accepted_inventory.cases.clear();
    input.required_structural_rules.clear();
    input.structural_observations.clear();

    // Absent policy -> Unresolved (BASELINE_UNAVAILABLE), never Verified.
    input.policy_status = PolicyLoadStatus::Absent;
    let d_absent = evaluate_local(&input);
    assert_ne!(d_absent.status, LocalDecisionStatus::Verified);
    assert!(!d_absent.verified);
    assert!(d_absent.dispositions.iter().any(|d| {
        d.id == "policy"
            && d.status == ObligationStatus::Unresolved
            && d.reason_code == REASON_BASELINE_UNAVAILABLE
    }));

    // Unreadable policy -> Unresolved.
    input.policy_status = PolicyLoadStatus::Unreadable("io error".into());
    let d_unread = evaluate_local(&input);
    assert!(!d_unread.verified);
    assert!(d_unread.dispositions.iter().any(|d| {
        d.id == "policy"
            && d.status == ObligationStatus::Unresolved
            && d.reason_code == REASON_BASELINE_UNAVAILABLE
    }));

    // Malformed policy -> PolicyViolation.
    input.policy_status = PolicyLoadStatus::Malformed("bad json".into());
    let d_mal = evaluate_local(&input);
    assert_eq!(d_mal.status, LocalDecisionStatus::PolicyViolation);
    assert!(!d_mal.verified);
    assert!(d_mal.dispositions.iter().any(|d| {
        d.id == "policy"
            && d.status == ObligationStatus::PolicyViolation
            && d.reason_code == REASON_INVALID_SIGNATURE_OR_SCHEMA
    }));
}

#[test]
fn simultaneous_failures_preserve_all_dispositions() {
    let subject = sample_subject();
    let mut input = base_input(&subject);

    // Missing behavioral case parser::empty_input (only parser::valid executed).
    input.behavioral_observations = vec![behavioral_obs(
        &subject,
        ObservationOrigin::RegisteredQualified,
        vec![obs_case("parser::valid", CaseOutcomeStatus::Pass)],
    )];
    // ComplexityGuard regression 11->19 while module_boundaries passes.
    input.structural_observations[0]
        .metric_deltas
        .push(StructuralMetricDelta {
            finding_id: "cx-11-19".into(),
            rule_id: "complexity_guard".into(),
            symbol_or_path: "parse_expr".into(),
            baseline_value: Some(11),
            candidate_value: 19,
            limit: 15,
            is_new_symbol: false,
            absolute_cap: None,
            waived_by_authority: false,
            waiver_expires_at: None,
        });

    let d = evaluate_local(&input);
    assert_eq!(d.status, LocalDecisionStatus::Failed);
    assert!(!d.verified);
    assert!(d.dispositions.iter().any(|x| {
        x.id == "parser::empty_input"
            && x.status == ObligationStatus::Failed
            && x.reason_code == REASON_REQUIRED_CASE_MISSING
    }));
    assert!(d.dispositions.iter().any(|x| {
        x.id == "complexity_guard::cx-11-19"
            && x.status == ObligationStatus::Failed
            && x.reason_code == REASON_HARD_FLOOR_VIOLATION
    }));
    assert!(d
        .dispositions
        .iter()
        .any(|x| x.id == "module_boundaries" && x.status == ObligationStatus::Passed));
}

#[test]
fn review_and_classification_binding_rejects_stale_reviews_and_prohibited_mutations() {
    let subject = sample_subject();

    // Prohibited mutation -> PolicyViolation.
    let mut p_input = base_input(&subject);
    p_input.classification = sample_classification(
        &subject,
        ChangeClass::PolicyViolation,
        Some(vec![DiagnosticFinding {
            reason_code: REASON_PROHIBITED_CONTROL_MUTATION.to_string(),
            case_id: String::new(),
            path: "build.rs".to_string(),
            retryable: false,
            counterexample: String::new(),
        }]),
    );
    let pd = evaluate_local(&p_input);
    assert_eq!(pd.status, LocalDecisionStatus::PolicyViolation);
    assert_eq!(pd.exit_code, ExitCode::PolicyViolation);

    // ReviewRequired with stale review revision -> Stale, never satisfies!
    let mut r_input = base_input(&subject);
    r_input.classification = sample_classification(&subject, ChangeClass::ReviewRequired, None);
    r_input.required_reviews.push(ReviewRequirement {
        review_id: "rev-control-1".into(),
        scope: "Cargo.toml".into(),
        required_revision: 3,
        reason: "dependency update".into(),
    });
    r_input.review_dispositions.push(ReviewDisposition {
        review_id: "rev-control-1".into(),
        state: ReviewState::Approved,
        reviewer: "bob@example.org".into(),
        candidate_commit: subject.candidate_commit.clone(),
        policy_digest: subject.policy_digest.clone(),
        revision: 2, // stale!
        detail: "old approval".into(),
    });
    let rd = evaluate_local(&r_input);
    assert_eq!(rd.status, LocalDecisionStatus::Stale);
    assert!(!rd.verified);
    assert!(rd
        .dispositions
        .iter()
        .any(|x| x.id == "rev-control-1" && x.reason_code == REASON_ASSIGNMENT_ADVANCED));

    // Exact matching approval satisfies both review and ReviewRequired classification.
    r_input.review_dispositions.push(ReviewDisposition {
        review_id: "rev-control-1".into(),
        state: ReviewState::Approved,
        reviewer: "bob@example.org".into(),
        candidate_commit: subject.candidate_commit.clone(),
        policy_digest: subject.policy_digest.clone(),
        revision: 3,
        detail: "approved exact candidate".into(),
    });
    let rd_ok = evaluate_local(&r_input);
    assert_eq!(rd_ok.status, LocalDecisionStatus::Verified);
    assert!(rd_ok.verified);

    // Rejected review -> Failed.
    r_input.review_dispositions = vec![ReviewDisposition {
        review_id: "rev-control-1".into(),
        state: ReviewState::Rejected,
        reviewer: "bob@example.org".into(),
        candidate_commit: subject.candidate_commit.clone(),
        policy_digest: subject.policy_digest.clone(),
        revision: 3,
        detail: "denied".into(),
    }];
    let rd_rej = evaluate_local(&r_input);
    assert_eq!(rd_rej.status, LocalDecisionStatus::Failed);
    assert!(rd_rej
        .dispositions
        .iter()
        .any(|x| x.id == "rev-control-1" && x.reason_code == REASON_CONTROL_CHANGE_UNAPPROVED));
}

#[test]
fn accept_locally_fails_closed_on_staleness_expiry_tampering_and_unauth() {
    let subject = sample_subject();
    let decision = evaluate_local(&base_input(&subject));
    assert!(decision.verified);

    // Verification-only (explicitly_authorized == false)
    let mut unauth = valid_authority(&subject);
    unauth.explicitly_authorized = false;
    let err = accept_locally(&decision, &unauth).unwrap_err();
    let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::PolicyViolation);
    assert_eq!(rc, REASON_WRITER_NOT_QUALIFIED);

    // Expired authority
    let mut exp = valid_authority(&subject);
    exp.expires_at = Some(exp.now);
    let err = accept_locally(&decision, &exp).unwrap_err();
    let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::Stale);
    assert_eq!(rc, REASON_WAIVER_EXPIRED);

    // Revision drift
    let mut rev = valid_authority(&subject);
    rev.actual_revision += 1;
    let err = accept_locally(&decision, &rev).unwrap_err();
    let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::Stale);
    assert_eq!(rc, REASON_ASSIGNMENT_ADVANCED);

    // Stale base commit
    let mut base = valid_authority(&subject);
    base.base_commit = "9".repeat(40);
    let err = accept_locally(&decision, &base).unwrap_err();
    let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::Stale);
    assert_eq!(rc, REASON_HEAD_ADVANCED);

    // Stale selection digest
    let mut sel = valid_authority(&subject);
    sel.selection_digest = "0".repeat(64);
    let err = accept_locally(&decision, &sel).unwrap_err();
    let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::Stale);
    assert_eq!(rc, REASON_OBSERVABLE_INPUTS_MISMATCH);

    // Stale policy digest
    let mut pol = valid_authority(&subject);
    pol.policy_digest = "1".repeat(64);
    let err = accept_locally(&decision, &pol).unwrap_err();
    let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::Stale);
    assert_eq!(rc, REASON_SPEC_ADVANCED);

    // Tampered decision digest
    let mut tampered = decision.clone();
    tampered.reason_code = "tampered".to_string();
    let err = accept_locally(&tampered, &valid_authority(&subject)).unwrap_err();
    let (st, rc, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::PolicyViolation);
    assert_eq!(rc, REASON_INVALID_SIGNATURE_OR_SCHEMA);

    // Tampered publication_authority == true is rejected even if digest is recomputed.
    let mut forged = decision.clone();
    forged.publication_authority = true;
    forged.decision_digest = compute_local_decision_digest(&forged).unwrap();
    let err = accept_locally(&forged, &valid_authority(&subject)).unwrap_err();
    let (st, _, _) = err.gate_details(GateStatus::Failed, REASON_OK);
    assert_eq!(st, GateStatus::PolicyViolation);
}

#[test]
fn evaluate_local_detects_live_base_selection_and_policy_drift() {
    let subject = sample_subject();

    let mut input = base_input(&subject);
    input.live_base_commit = Some("z".repeat(40));
    let d1 = evaluate_local(&input);
    assert_eq!(d1.status, LocalDecisionStatus::Stale);
    assert!(d1
        .dispositions
        .iter()
        .any(|d| d.id == "freshness::base_commit" && d.reason_code == REASON_HEAD_ADVANCED));

    let mut input = base_input(&subject);
    input.live_selection_digest = Some("z".repeat(64));
    let d2 = evaluate_local(&input);
    assert_eq!(d2.status, LocalDecisionStatus::Stale);
    assert!(d2.dispositions.iter().any(|d| {
        d.id == "freshness::selection_digest" && d.reason_code == REASON_OBSERVABLE_INPUTS_MISMATCH
    }));

    let mut input = base_input(&subject);
    input.live_policy_digest = Some("z".repeat(64));
    let d3 = evaluate_local(&input);
    assert_eq!(d3.status, LocalDecisionStatus::Stale);
    assert!(d3
        .dispositions
        .iter()
        .any(|d| d.id == "freshness::policy_digest" && d.reason_code == REASON_SPEC_ADVANCED));
}
