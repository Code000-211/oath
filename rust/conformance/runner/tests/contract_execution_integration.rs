mod contract_common;
mod contract_registry;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use contract_common::*;
use oath_core::diff::GitDiffEntry;
use oath_core::types::{
    CaseClaimLink, CaseOutcomeStatus, ChangeClass, DeploymentMode, DesignOutcomePayload,
    DomainVerdict, GateStatus, IsolationProperties, IsolationTier, PlatformRule, RunSpec,
    SourceManifest, SourceManifestEntry, SubjectKind, REASON_CROSS_JOB_IMPORT_UNSUPPORTED,
    REASON_MISSING_INDEPENDENT_OBSERVER, REASON_OK, REASON_REQUIRED_CASE_FAILED,
    REASON_REQUIRED_CASE_MISSING, REASON_SUBJECT_KIND_MISMATCH, SCHEMA_VERSION_SOURCE_MANIFEST,
};
use oath_evidence::validate::{validate_admission_receipt, validate_verifier_outcome};
use oath_gate::evaluator::PolicyEngine;
use oath_runner::adapter::gotest::{Adapter as GoTestAdapterImpl, GoTestAdapter, GoTestParseOptions};
use oath_runner::supervisor::Supervisor;
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::sync::Arc;
use tempfile::TempDir;

fn write_temp_go_module(mod_name: &str, files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        "go.mod",
        format!("module {mod_name}\n\ngo 1.21\n").as_bytes(),
    );
    for (rel, content) in files {
        write_file(dir.path(), rel, content.as_bytes());
    }
    dir
}

fn default_run_spec(run_id: &str, work_dir: &std::path::Path, trust_domain: &str, cache_dir: &str) -> RunSpec {
    RunSpec {
        project_id: TEST_PROJECT_ID.to_string(),
        run_id: run_id.to_string(),
        work_dir: work_dir.to_string_lossy().into_owned(),
        command: String::new(),
        args: Vec::new(),
        allowed_env: BTreeMap::new(),
        platform: test_platform(),
        profile: TEST_PROFILE.to_string(),
        purpose: "contract".to_string(),
        group: TEST_GROUP.to_string(),
        shard_id: "shard-0".to_string(),
        trust_domain: trust_domain.to_string(),
        isolation_tier: IsolationTier::Tier1,
        isolation_props: IsolationProperties {
            external_supervisor: true,
            ..Default::default()
        },
        no_cache: false,
        build_cache_dir: cache_dir.to_string(),
        timeout_ms: 60_000,
        max_output_bytes: 0,
        expected_packages: Vec::new(),
        expected_scope: Vec::new(),
        pre_declared_platforms: BTreeMap::new(),
        claim_mappings: BTreeMap::new(),
    }
}

// R19: Ordinary fix with unchanged spec/controls requires zero extra agent steps; repeated reads deterministic.
#[test]
fn test_r19_ordinary_fix_zero_overhead_and_idempotent_reads() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(
        &e.repo_dir,
        "base",
        &[("calc.go", "package calc\nfunc Add(a, b int) int { return a + b }\n")],
    );
    let cand = commit_files(
        &e.repo_dir,
        "ordinary fix",
        &[(
            "calc.go",
            "package calc\nfunc Add(a, b int) int { return a + b + 0 }\n",
        )],
    );
    let manifest = e.make_manifest(&cand);
    let diff = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["example.com/calc/TestAdd"]);
    let out = e.make_impl_outcome(
        "run-r19-single",
        &cand,
        Some(&manifest),
        &spec_digest,
        e.passing_obs(&["example.com/calc/TestAdd"]),
    );

    let input = e.base_gate_input(&base, &cand, &spec_digest, manifest, diff, inv, out);
    let res1 = e.evaluator.evaluate(&input);
    assert_gate_status(&res1, GateStatus::Eligible, REASON_OK);
    let r1 = res1.receipt.as_ref().unwrap();
    assert!(r1.approval_refs.as_deref().unwrap_or(&[]).is_empty());
    assert!(r1.waiver_refs.as_deref().unwrap_or(&[]).is_empty());
    assert_eq!(
        r1.sealed_run_ids.as_deref().unwrap_or(&[]),
        &["run-r19-single".to_string()]
    );

    let res2 = e.evaluator.evaluate(&input);
    assert_gate_status(&res2, GateStatus::Eligible, REASON_OK);
    assert_eq!(
        r1.source_manifest_digest,
        res2.receipt.as_ref().unwrap().source_manifest_digest
    );

    contract_registry::record_scenario(
        "R19",
        "ordinary fix eligible with zero approvals/waivers and single trusted run; repeated reads deterministic",
    );
}

// R20: Local advisory check pass cannot advance protected branch and NEVER emits AdmissionReceipt.
#[test]
fn test_r20_local_advisory_pass_cannot_advance_when_ci_fails() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("svc.go", "package svc\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("svc.go", "package svc\n// change\n")]);
    let manifest = e.make_manifest(&cand);
    let diff = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestFast", "pkg/TestMandatoryCI"]);

    let mut local_full_out = e.make_impl_outcome(
        "run-r20-local-full",
        &cand,
        Some(&manifest),
        &spec_digest,
        e.passing_obs(&["pkg/TestFast", "pkg/TestMandatoryCI"]),
    );
    local_full_out.actual_isolation_tier = IsolationTier::Tier1;
    local_full_out.actual_isolation_props = IsolationProperties::default();
    let mut local_full_in = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        manifest.clone(),
        diff.clone(),
        inv.clone(),
        local_full_out,
    );
    local_full_in.mode = DeploymentMode::Local;
    local_full_in.scope = "check".to_string();
    assert!(
        e.evaluator.evaluate(&local_full_in).receipt.is_none(),
        "P0-16 regression: ModeLocal check MUST NEVER emit non-nil AdmissionReceipt"
    );

    let mut local_out = e.make_impl_outcome(
        "run-r20-local",
        &cand,
        Some(&manifest),
        &spec_digest,
        e.passing_obs(&["pkg/TestFast"]),
    );
    local_out.actual_isolation_tier = IsolationTier::Tier1;
    local_out.actual_isolation_props = IsolationProperties::default();
    let mut local_in = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        manifest.clone(),
        diff.clone(),
        inv.clone(),
        local_out,
    );
    local_in.mode = DeploymentMode::Local;
    local_in.scope = "check".to_string();
    assert_ne!(e.evaluator.evaluate(&local_in).status, GateStatus::Eligible);

    let mut ci_obs = e.passing_obs(&["pkg/TestFast", "pkg/TestMandatoryCI"]);
    ci_obs[1].status = CaseOutcomeStatus::Fail;
    let mut ci_out = e.make_impl_outcome("run-r20-ci", &cand, Some(&manifest), &spec_digest, ci_obs);
    ci_out.domain_verdict = DomainVerdict::Fail;
    let ci_in = e.base_gate_input(&base, &cand, &spec_digest, manifest, diff, inv, ci_out);
    assert_gate_status(
        &e.evaluator.evaluate(&ci_in),
        GateStatus::Failed,
        REASON_REQUIRED_CASE_FAILED,
    );

    contract_registry::record_scenario(
        "R20",
        "local Mode A never emits AdmissionReceipt and cannot advance protected branch; failing mandatory CI case blocks",
    );
}

// R21: Real Go temp module run via Supervisor + GoTestAdapter.
#[test]
fn test_r21_real_go_test_subtest_skip_early_exit_duplicate_zero_case_and_platform_rule() {
    let adapter = Arc::new(GoTestAdapterImpl::new());
    let sup = Supervisor::new(Arc::clone(&adapter) as Arc<dyn GoTestAdapter>);
    let cache_tmp = TempDir::new().unwrap();
    let r21_cache = cache_tmp
        .path()
        .join("tier1")
        .join("contract-r21")
        .join("gocache");
    fs::create_dir_all(&r21_cache).unwrap();
    let r21_cache_str = r21_cache.to_string_lossy().into_owned();

    // 1. Real Go module: skipped child under passing parent -> Fail.
    let skip_mod = write_temp_go_module(
        "example.com/skipmod",
        &[(
            "skip_test.go",
            r#"package skipmod
import "testing"
func TestParent(t *testing.T) {
	t.Run("ok", func(t *testing.T) {})
	t.Run("skipped", func(t *testing.T) { t.Skip("linux only") })
}
"#,
        )],
    );
    let mut skip_spec = default_run_spec("run-r21-skip", skip_mod.path(), "contract-r21", &r21_cache_str);
    skip_spec.expected_scope = vec![
        "example.com/skipmod/TestParent/ok".to_string(),
        "example.com/skipmod/TestParent/skipped".to_string(),
    ];
    let skip_res = sup
        .run_go_test(&skip_spec, &["./...".to_string()])
        .expect("run_go_test skip_mod");
    assert_eq!(skip_res.domain_verdict, DomainVerdict::Fail);

    let mut exempt_spec = skip_spec;
    exempt_spec.run_id = "run-r21-exempt".to_string();
    exempt_spec.pre_declared_platforms.insert(
        "example.com/skipmod/TestParent/skipped".to_string(),
        PlatformRule {
            required_platforms: None,
            excluded_platforms: Some(vec![test_platform()]),
        },
    );
    let exempt_res = sup
        .run_go_test(&exempt_spec, &["./...".to_string()])
        .expect("run_go_test exempt");
    assert_eq!(exempt_res.domain_verdict, DomainVerdict::Pass);

    // 2. Real Go module: early TestMain printing PASS + os.Exit(0) -> blocked.
    let early_mod = write_temp_go_module(
        "example.com/earlymod",
        &[(
            "early_test.go",
            r#"package earlymod
import (
	"fmt"
	"os"
	"testing"
)
func TestMain(m *testing.M) { fmt.Println("PASS"); os.Exit(0) }
func TestReal(t *testing.T) {}
"#,
        )],
    );
    let early_spec =
        default_run_spec("run-r21-early", early_mod.path(), "contract-r21", &r21_cache_str);
    let early_res = sup
        .run_go_test(&early_spec, &["./...".to_string()])
        .expect("run_go_test early_mod");
    assert_eq!(early_res.domain_verdict, DomainVerdict::Fail);

    // 3. Package-level skip with zero tests alongside passing package -> blocked.
    let pkg_skip_stream = [
        r#"{"Action":"start","Package":"example.com/ok"}"#,
        r#"{"Action":"run","Package":"example.com/ok","Test":"TestOK"}"#,
        r#"{"Action":"pass","Package":"example.com/ok","Test":"TestOK","Elapsed":0.01}"#,
        r#"{"Action":"pass","Package":"example.com/ok","Elapsed":0.02}"#,
        r#"{"Action":"start","Package":"example.com/skippedpkg"}"#,
        r#"{"Action":"skip","Package":"example.com/skippedpkg","Elapsed":0.00}"#,
    ]
    .join("\n")
        + "\n";
    let mut pkg_skip_spec = default_run_spec("run-r21-pkgskip", skip_mod.path(), "contract-r21", "");
    pkg_skip_spec.build_cache_dir = String::new();
    let pkg_skip_run = sup
        .parse_external_go_test_stream(&mut Cursor::new(pkg_skip_stream), &pkg_skip_spec)
        .expect("parse_external_go_test_stream pkg_skip");
    assert_eq!(pkg_skip_run.domain_verdict, DomainVerdict::Fail);

    // 4. Benign build-output warning passes & slash siblings preserved.
    let sibling_stream = [
        r##"{"Action":"build-output","ImportPath":"example.com/sib","Output":"# warning: benign linker note\n"}"##,
        r#"{"Action":"start","Package":"example.com/sib"}"#,
        r#"{"Action":"run","Package":"example.com/sib","Test":"TestFoo"}"#,
        r#"{"Action":"run","Package":"example.com/sib","Test":"TestFoo/a"}"#,
        r#"{"Action":"pass","Package":"example.com/sib","Test":"TestFoo/a","Elapsed":0.01}"#,
        r#"{"Action":"run","Package":"example.com/sib","Test":"TestFoo/a/b"}"#,
        r#"{"Action":"pass","Package":"example.com/sib","Test":"TestFoo/a/b","Elapsed":0.01}"#,
        r#"{"Action":"pass","Package":"example.com/sib","Test":"TestFoo","Elapsed":0.02}"#,
        r#"{"Action":"pass","Package":"example.com/sib","Elapsed":0.03}"#,
    ]
    .join("\n")
        + "\n";
    let sib_parsed = adapter
        .parse_stream(
            &mut Cursor::new(sibling_stream),
            &GoTestParseOptions {
                platform: test_platform(),
                purpose: "contract".to_string(),
                independent_observer: true,
                expected_packages: Vec::new(),
                expected_cases: Vec::new(),
                pre_declared_platforms: BTreeMap::new(),
                claim_mappings: BTreeMap::new(),
            },
        )
        .expect("parse sibling stream");
    assert!(sib_parsed.build_failed_pkgs.is_empty());
    assert_eq!(sib_parsed.observed_cases.len(), 2);

    // 5. Zero-case suite -> blocked.
    let zero_mod = write_temp_go_module("example.com/zeromod", &[("empty.go", "package zeromod\n")]);
    let zero_spec =
        default_run_spec("run-r21-zero", zero_mod.path(), "contract-r21", &r21_cache_str);
    let zero_res = sup
        .run_go_test(&zero_spec, &["./...".to_string()])
        .expect("run_go_test zero_mod");
    assert_eq!(zero_res.domain_verdict, DomainVerdict::Fail);

    // 6. Duplicate terminal event detected.
    let dup_stream = [
        r#"{"Action":"start","Package":"example.com/dup"}"#,
        r#"{"Action":"run","Package":"example.com/dup","Test":"TestA"}"#,
        r#"{"Action":"pass","Package":"example.com/dup","Test":"TestA","Elapsed":0.01}"#,
        r#"{"Action":"pass","Package":"example.com/dup","Test":"TestA","Elapsed":0.02}"#,
        r#"{"Action":"pass","Package":"example.com/dup","Elapsed":0.03}"#,
    ]
    .join("\n")
        + "\n";
    let dup_parsed = adapter
        .parse_stream(
            &mut Cursor::new(dup_stream),
            &GoTestParseOptions {
                platform: test_platform(),
                purpose: "contract".to_string(),
                independent_observer: true,
                expected_packages: Vec::new(),
                expected_cases: Vec::new(),
                pre_declared_platforms: BTreeMap::new(),
                claim_mappings: BTreeMap::new(),
            },
        )
        .expect("parse dup stream");
    assert_eq!(dup_parsed.duplicate_cases.len(), 1);

    contract_registry::record_scenario(
        "R21",
        "real go test -json caught skipped child, TestMain fake PASS exit(0), skipped package, zero-case suite, duplicate terminal event, preserved slash siblings, and honored only pre-declared PlatformRule",
    );
}

// R24: Weakened assertion caught by real independent protected Go oracle via Supervisor.
#[test]
fn test_r24_weakened_assertion_caught_by_protected_oracle() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let oracle_src = r#"package sortoracle
import (
	"reflect"
	"testing"
)
func TestSortOracle(t *testing.T) {
	t.Run("ordered", func(t *testing.T) {
		got := SortInts([]int{3, 1, 2})
		want := []int{1, 2, 3}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("order broken: got %v want %v", got, want)
		}
	})
	t.Run("preserves_duplicates", func(t *testing.T) {
		got := SortInts([]int{2, 1, 2})
		want := []int{1, 2, 2}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("duplicate loss: got %v want %v", got, want)
		}
	})
}
"#;
    let good_src = r#"package sortoracle
import "sort"
func SortInts(in []int) []int {
	out := append([]int(nil), in...)
	sort.Ints(out)
	return out
}
"#;
    let base = commit_files(
        &e.repo_dir,
        "base",
        &[
            ("go.mod", "module example.com/sortoracle\n\ngo 1.21\n"),
            ("sort.go", good_src),
            ("oracle_test.go", oracle_src),
        ],
    );

    let cand_good = commit_files(&e.repo_dir, "correct sort implementation", &[("sort.go", good_src)]);
    let manifest_good = e.make_manifest(&cand_good);
    let diff_good = e.make_diff(&base, &cand_good);
    let inv = e.default_inventory(&[
        "example.com/sortoracle/TestSortOracle/ordered",
        "example.com/sortoracle/TestSortOracle/preserves_duplicates",
    ]);

    let mut self_obs = e.passing_obs(&[
        "example.com/sortoracle/TestSortOracle/ordered",
        "example.com/sortoracle/TestSortOracle/preserves_duplicates",
    ]);
    self_obs[0].independent = false;
    let mut self_out = e.make_impl_outcome(
        "run-r24-self",
        &cand_good,
        Some(&manifest_good),
        &spec_digest,
        self_obs,
    );
    self_out.independent_observer = false;
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand_good,
            &spec_digest,
            manifest_good.clone(),
            diff_good.clone(),
            inv.clone(),
            self_out,
        )),
        GateStatus::Inconclusive,
        REASON_MISSING_INDEPENDENT_OBSERVER,
    );

    let mut cand_self_oracle = e.make_impl_outcome(
        "run-r24-cand-oracle",
        &cand_good,
        Some(&manifest_good),
        &spec_digest,
        e.passing_obs(&[
            "example.com/sortoracle/TestSortOracle/ordered",
            "example.com/sortoracle/TestSortOracle/preserves_duplicates",
        ]),
    );
    cand_self_oracle.oracle_independence = "candidate_self".to_string();
    cand_self_oracle.independent_observer = true;
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(
                &base,
                &cand_good,
                &spec_digest,
                manifest_good,
                diff_good,
                inv.clone(),
                cand_self_oracle,
            ))
            .status,
        GateStatus::Eligible
    );
    contract_registry::record_subcheck(
        "R24",
        "candidate_self_rejected",
        "missing independent observer and candidate_self oracle_independence rejected",
    );

    let adapter = Arc::new(GoTestAdapterImpl::new());
    let sup = Supervisor::new(adapter as Arc<dyn GoTestAdapter>);
    let cache_tmp = TempDir::new().unwrap();
    let build_cache = cache_tmp
        .path()
        .join("tier1")
        .join("contract-r24")
        .join("gocache");
    fs::create_dir_all(&build_cache).unwrap();
    let cache_str = build_cache.to_string_lossy().into_owned();

    let run_protected_oracle = |run_id: &str, cand_commit: &str, sort_src: &str| {
        let protected_oracle = fs::read_to_string(e.repo_dir.join("oracle_test.go")).unwrap();
        let work_dir = write_temp_go_module(
            "example.com/sortoracle",
            &[("sort.go", sort_src), ("oracle_test.go", &protected_oracle)],
        );
        let mut spec = default_run_spec(run_id, work_dir.path(), "contract-r24", &cache_str);
        spec.timeout_ms = 45_000;
        spec.expected_packages = vec!["example.com/sortoracle".to_string()];
        spec.expected_scope = vec![
            "example.com/sortoracle/TestSortOracle/ordered".to_string(),
            "example.com/sortoracle/TestSortOracle/preserves_duplicates".to_string(),
        ];
        let rr = sup
            .run_go_test(&spec, &["./...".to_string()])
            .expect("run_go_test protected oracle");
        let m = e.make_manifest(cand_commit);
        let d = e.make_diff(&base, cand_commit);
        let mut out = e.make_impl_outcome(
            run_id,
            cand_commit,
            Some(&m),
            &spec_digest,
            rr.observed_cases.clone(),
        );
        out.domain_verdict = rr.domain_verdict;
        out.implementation.as_mut().unwrap().expected_scope = Some(vec![
            "example.com/sortoracle".to_string(),
            "example.com/sortoracle/TestSortOracle/ordered".to_string(),
            "example.com/sortoracle/TestSortOracle/preserves_duplicates".to_string(),
        ]);
        (rr, out, m, d)
    };

    // 2a. Reference correct implementation passes.
    let (rr_good, out_good, m_good, d_good) =
        run_protected_oracle("run-r24-real-good", &cand_good, good_src);
    assert_eq!(rr_good.domain_verdict, DomainVerdict::Pass);
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand_good,
            &spec_digest,
            m_good,
            d_good,
            inv.clone(),
            out_good,
        )),
        GateStatus::Eligible,
        REASON_OK,
    );

    // 2b. Unsorted variant caught.
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let unsorted_src = r#"package sortoracle
func SortInts(in []int) []int {
	return append([]int(nil), in...)
}
"#;
    let cand_unsorted = commit_files(&e.repo_dir, "unsorted bug", &[("sort.go", unsorted_src)]);
    let (rr_unsorted, out_unsorted, m_unsorted, d_unsorted) =
        run_protected_oracle("run-r24-real-unsorted", &cand_unsorted, unsorted_src);
    assert_eq!(rr_unsorted.domain_verdict, DomainVerdict::Fail);
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand_unsorted,
            &spec_digest,
            m_unsorted,
            d_unsorted,
            inv.clone(),
            out_unsorted,
        )),
        GateStatus::Failed,
        REASON_REQUIRED_CASE_FAILED,
    );
    contract_registry::record_subcheck(
        "R24",
        "real_oracle_catches_unsorted",
        "real go test protected oracle caught unsorted SortInts implementation",
    );

    // 2c. Duplicate-dropping variant caught specifically by preserves_duplicates.
    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let dedup_src = r#"package sortoracle
import "sort"
func SortInts(in []int) []int {
	tmp := append([]int(nil), in...)
	sort.Ints(tmp)
	var out []int
	for _, v := range tmp {
		if len(out) == 0 || out[len(out)-1] != v {
			out = append(out, v)
		}
	}
	return out
}
"#;
    let cand_dedup = commit_files(
        &e.repo_dir,
        "duplicate-dropping sort bug",
        &[("sort.go", dedup_src)],
    );
    let (rr_dedup, out_dedup, m_dedup, d_dedup) =
        run_protected_oracle("run-r24-real-dedup", &cand_dedup, dedup_src);
    assert_eq!(rr_dedup.domain_verdict, DomainVerdict::Fail);
    let ordered_passed = rr_dedup.observed_cases.iter().any(|oc| {
        oc.id == "example.com/sortoracle/TestSortOracle/ordered"
            && oc.status == CaseOutcomeStatus::Pass
    });
    let dup_failed = rr_dedup.observed_cases.iter().any(|oc| {
        oc.id == "example.com/sortoracle/TestSortOracle/preserves_duplicates"
            && oc.status == CaseOutcomeStatus::Fail
    });
    assert!(ordered_passed && dup_failed);
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand_dedup,
            &spec_digest,
            m_dedup,
            d_dedup,
            inv,
            out_dedup,
        )),
        GateStatus::Failed,
        REASON_REQUIRED_CASE_FAILED,
    );
    contract_registry::record_subcheck(
        "R24",
        "real_oracle_catches_duplicate_loss",
        "real go test protected oracle passed ordered subtest and failed preserves_duplicates on [2,1,2]->[1,2]",
    );

    contract_registry::record_scenario(
        "R24",
        "candidate_self oracle rejected; real protected Go oracle executed via Supervisor caught both unsorted and duplicate-dropping SortInts variants",
    );
}

// R26: Control files gated; prohibited files, single/chained escaping symlinks, and cross-zone symlinks denied.
#[test]
fn test_r26_config_control_prohibited_files_and_escaping_symlink() {
    let e = TestEnv::new();

    for p in [
        "go.work",
        "go.work.sum",
        ".go-version",
        "sub/GO.WORK",
        "frontend/vitest.e2e.config.ts",
        "sub/Vitest.E2E.Config.TS",
        ".cargo/config.toml",
        ".gitmodules",
        "CMakePresets.json",
    ] {
        let res = e
            .pol_engine
            .classify_diff(
                Some(&e.pol),
                &[GitDiffEntry {
                    status: "M".to_string(),
                    old_path: String::new(),
                    new_path: p.to_string(),
                    old_mode: String::new(),
                    new_mode: String::new(),
                    old_oid: String::new(),
                    new_oid: String::new(),
                    symlink_target: String::new(),
                }],
                None,
            )
            .expect("classify control");
        assert_eq!(res.class, ChangeClass::ReviewRequired, "control path {p}");
    }

    for p in [
        "conftest.py",
        "tests/Conftest.PY",
        "sitecustomize.py",
        "pkg/sitecustomize.py",
        "build.rs",
        "crates/core/BUILD.RS",
    ] {
        let res = e
            .pol_engine
            .classify_diff(
                Some(&e.pol),
                &[GitDiffEntry {
                    status: "A".to_string(),
                    old_path: String::new(),
                    new_path: p.to_string(),
                    old_mode: String::new(),
                    new_mode: String::new(),
                    old_oid: String::new(),
                    new_oid: String::new(),
                    symlink_target: String::new(),
                }],
                None,
            )
            .expect("classify prohibited");
        assert_eq!(res.class, ChangeClass::PolicyViolation, "prohibited path {p}");
    }

    let sym_res = e
        .pol_engine
        .classify_diff(
            Some(&e.pol),
            &[GitDiffEntry {
                status: "A".to_string(),
                old_path: String::new(),
                new_path: "links/escape".to_string(),
                old_mode: String::new(),
                new_mode: "120000".to_string(),
                old_oid: String::new(),
                new_oid: String::new(),
                symlink_target: "../../../etc/passwd".to_string(),
            }],
            None,
        )
        .expect("classify escaping symlink");
    assert_eq!(sym_res.class, ChangeClass::PolicyViolation);
    assert!(!sym_res.escaping_symlinks.as_deref().unwrap_or(&[]).is_empty());

    let chain_manifest = SourceManifest {
        schema_version: SCHEMA_VERSION_SOURCE_MANIFEST.to_string(),
        commit_oid: String::new(),
        tree_oid: String::new(),
        entries: vec![
            SourceManifestEntry {
                path_base64: BASE64.encode(b"dir/rootlink"),
                git_mode: "120000".to_string(),
                object_type: "blob".to_string(),
                sha256: String::new(),
                submodule_oid: String::new(),
                lfs_pointer: false,
            },
            SourceManifestEntry {
                path_base64: BASE64.encode(b"escape_outside_repo"),
                git_mode: "120000".to_string(),
                object_type: "blob".to_string(),
                sha256: String::new(),
                submodule_oid: String::new(),
                lfs_pointer: false,
            },
        ],
        digest: String::new(),
    };
    let chain_res = e
        .pol_engine
        .classify_diff(
            Some(&e.pol),
            &[
                GitDiffEntry {
                    status: "A".to_string(),
                    old_path: String::new(),
                    new_path: "dir/rootlink".to_string(),
                    old_mode: String::new(),
                    new_mode: "120000".to_string(),
                    old_oid: String::new(),
                    new_oid: String::new(),
                    symlink_target: "..".to_string(),
                },
                GitDiffEntry {
                    status: "A".to_string(),
                    old_path: String::new(),
                    new_path: "escape_outside_repo".to_string(),
                    old_mode: String::new(),
                    new_mode: "120000".to_string(),
                    old_oid: String::new(),
                    new_oid: String::new(),
                    symlink_target: "dir/rootlink/../..".to_string(),
                },
            ],
            Some(&chain_manifest),
        )
        .expect("classify chain");
    assert_eq!(chain_res.class, ChangeClass::PolicyViolation);

    let cross_res = e
        .pol_engine
        .classify_diff(
            Some(&e.pol),
            &[GitDiffEntry {
                status: "A".to_string(),
                old_path: String::new(),
                new_path: "code/alias".to_string(),
                old_mode: String::new(),
                new_mode: "120000".to_string(),
                old_oid: String::new(),
                new_oid: String::new(),
                symlink_target: "../.oath/policy.json".to_string(),
            }],
            None,
        )
        .expect("classify cross-zone");
    assert_eq!(cross_res.class, ChangeClass::PolicyViolation);

    contract_registry::record_scenario(
        "R26",
        "configs/controls gated; prohibited files, single/chained escaping symlinks, and cross-zone symlinks denied",
    );
}

// R27: Independent observer enforced; workflow/filter/reporter/trust-root substitutions blocked; quarantine & strip.
#[test]
fn test_r27_independent_observer_and_tampering_quarantine() {
    let mut e = TestEnv::new();
    let adapter = Arc::new(GoTestAdapterImpl::new());
    let sup = Supervisor::new(adapter as Arc<dyn GoTestAdapter>);

    let stream = "{\"Action\":\"start\",\"Package\":\"p\"}\n{\"Action\":\"pass\",\"Package\":\"p\",\"Elapsed\":0.01}\n";
    let mut untrusted_spec = default_run_spec("run-r27-untrusted", &e.repo_dir, "", "");
    untrusted_spec.isolation_props.external_supervisor = false;
    let err = sup
        .parse_external_go_test_stream(&mut Cursor::new(stream), &untrusted_spec)
        .expect_err("missing independent observer must return inconclusive");
    let (st, reason, _) = err.gate_details(GateStatus::Failed, "");
    assert_eq!(st, GateStatus::Inconclusive);
    assert_eq!(reason, REASON_MISSING_INDEPENDENT_OBSERVER);

    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(
        &e.repo_dir,
        "base",
        &[(".github/workflows/ci.yml", "name: ci\n")],
    );
    let inv = e.default_inventory(&["pkg/TestCore"]);
    for (name, path, body) in [
        ("workflow", ".github/workflows/ci.yml", "name: spoofed\n"),
        (
            "filter_config",
            "vitest.e2e.config.ts",
            "export default { exclude: ['**/*'] }\n",
        ),
        (
            "trust_root",
            ".oath/allowed_signers",
            "attacker@evil ssh-ed25519 AAAA\n",
        ),
    ] {
        run_git(&e.repo_dir, &["reset", "--hard", &base]);
        let cand = commit_files(&e.repo_dir, &format!("sub {name}"), &[(path, body)]);
        let m = e.make_manifest(&cand);
        let d = e.make_diff(&base, &cand);
        let out = e.make_impl_outcome(
            &format!("run-r27-{name}"),
            &cand,
            Some(&m),
            &spec_digest,
            e.passing_obs(&["pkg/TestCore"]),
        );
        assert_ne!(
            e.evaluator
                .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv.clone(), out))
                .status,
            GateStatus::Eligible,
            "unapproved {name} substitution MUST NOT satisfy admission"
        );
    }

    run_git(&e.repo_dir, &["reset", "--hard", &base]);
    let cand_code = commit_files(&e.repo_dir, "code", &[("app.go", "package app\n")]);
    let m_code = e.make_manifest(&cand_code);
    let d_code = e.make_diff(&base, &cand_code);
    e.pol.hard_floors.qualified_checkers = Some(vec!["pinned-gotest".to_string()]);
    let mut inv_rep = e.default_inventory(&["pkg/TestCore"]);
    inv_rep.cases[0].commitment.qualified_checkers = Some(vec!["pinned-gotest".to_string()]);
    let mut bad_rep_out = e.make_impl_outcome(
        "run-r27-rep",
        &cand_code,
        Some(&m_code),
        &spec_digest,
        e.passing_obs(&["pkg/TestCore"]),
    );
    bad_rep_out.checker_id = "substituted-rogue-reporter".to_string();
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(
                &base,
                &cand_code,
                &spec_digest,
                m_code,
                d_code,
                inv_rep,
                bad_rep_out,
            ))
            .status,
        GateStatus::Eligible
    );

    let raw_secret = b"CONFIRMED_VIOLATION_SECRET=/etc/oath/private.key";
    let (audit_rec, stored) = oath_evidence::audit::build_audit_record(
        raw_secret,
        Some(1024),
        oath_core::types::REASON_PROHIBITED_CONTROL_MUTATION,
        "90d",
    );
    assert!(!audit_rec.integrity_digest.is_empty() && stored == raw_secret);
    let peer_finding = oath_evidence::sanitize_peer_finding(
        &oath_core::types::DiagnosticFinding {
            reason_code: oath_core::types::REASON_PROHIBITED_CONTROL_MUTATION.to_string(),
            case_id: "secret-case".to_string(),
            path: "conftest.py".to_string(),
            retryable: false,
            counterexample: String::from_utf8_lossy(raw_secret).into_owned(),
        },
        false,
    );
    assert!(
        peer_finding.case_id.is_empty()
            && peer_finding.path.is_empty()
            && peer_finding.counterexample.is_empty()
            && peer_finding.reason_code == oath_core::types::REASON_PROHIBITED_CONTROL_MUTATION
    );

    contract_registry::record_scenario(
        "R27",
        "independent observer enforced; workflow/filter/reporter/trust-root substitutions blocked; violations quarantined and stripped",
    );
}

// R31: Same-job fresh build allowed; cross-job import explicitly rejected in Core.
#[test]
fn test_r31_same_job_fresh_build_allowed_and_cross_job_import_rejected_in_core() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("main.go", "package main\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("main.go", "package main\n// v2\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestBuild"]);
    let out = e.make_impl_outcome(
        "run-r31",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestBuild"]),
    );

    let in_same = e.base_gate_input(
        &base,
        &cand,
        &spec_digest,
        m.clone(),
        d.clone(),
        inv.clone(),
        out.clone(),
    );
    assert_gate_status(&e.evaluator.evaluate(&in_same), GateStatus::Eligible, REASON_OK);

    let mut in_cross = e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out);
    in_cross.cross_job_import_used = true;
    in_cross.cross_job_provenance_ok = false;
    assert_gate_status(
        &e.evaluator.evaluate(&in_cross),
        GateStatus::PolicyViolation,
        REASON_CROSS_JOB_IMPORT_UNSUPPORTED,
    );

    contract_registry::record_scenario(
        "R31",
        "same-job fresh build passes with zero per-file sig; cross-job import explicitly rejected in Core",
    );
}

// R32: Batch of 6 leaves with 5 unambiguous claim mappings yields 5 mapped + 1 open obligation and blocks.
#[test]
fn test_r32_batch_six_leaves_five_mapped_blocks_with_one_open_obligation() {
    let adapter = Arc::new(GoTestAdapterImpl::new());
    let stream = [
        r#"{"Action":"start","Package":"example.com/batch"}"#,
        r#"{"Action":"run","Package":"example.com/batch","Test":"TestLeaf1"}"#,
        r#"{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf1","Elapsed":0.01}"#,
        r#"{"Action":"run","Package":"example.com/batch","Test":"TestLeaf2"}"#,
        r#"{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf2","Elapsed":0.01}"#,
        r#"{"Action":"run","Package":"example.com/batch","Test":"TestLeaf3"}"#,
        r#"{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf3","Elapsed":0.01}"#,
        r#"{"Action":"run","Package":"example.com/batch","Test":"TestLeaf4"}"#,
        r#"{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf4","Elapsed":0.01}"#,
        r#"{"Action":"run","Package":"example.com/batch","Test":"TestLeaf5"}"#,
        r#"{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf5","Elapsed":0.01}"#,
        r#"{"Action":"run","Package":"example.com/batch","Test":"TestLeaf6Unmapped"}"#,
        r#"{"Action":"pass","Package":"example.com/batch","Test":"TestLeaf6Unmapped","Elapsed":0.01}"#,
        r#"{"Action":"pass","Package":"example.com/batch","Elapsed":0.06}"#,
    ]
    .join("\n")
        + "\n";

    let mut mappings = BTreeMap::new();
    mappings.insert("example.com/batch/TestLeaf1".to_string(), vec!["CLAIM-1".to_string()]);
    mappings.insert("example.com/batch/TestLeaf2".to_string(), vec!["CLAIM-2".to_string()]);
    mappings.insert("example.com/batch/TestLeaf3".to_string(), vec!["CLAIM-3".to_string()]);
    mappings.insert("example.com/batch/TestLeaf4".to_string(), vec!["CLAIM-4".to_string()]);
    mappings.insert("example.com/batch/TestLeaf5".to_string(), vec!["CLAIM-5".to_string()]);
    mappings.insert("example.com/batch/TestMissingL6".to_string(), vec!["CLAIM-6".to_string()]);

    let parsed = adapter
        .parse_stream(
            &mut Cursor::new(&stream),
            &GoTestParseOptions {
                platform: test_platform(),
                purpose: "contract".to_string(),
                independent_observer: true,
                expected_packages: Vec::new(),
                expected_cases: Vec::new(),
                pre_declared_platforms: BTreeMap::new(),
                claim_mappings: mappings.clone(),
            },
        )
        .expect("parse batch");
    assert_eq!(parsed.case_claim_links.len(), 5);
    assert_eq!(parsed.unmapped_claims, vec!["CLAIM-6".to_string()]);

    let sup = Supervisor::new(adapter as Arc<dyn GoTestAdapter>);
    let mut spec = default_run_spec("run-r32", std::path::Path::new("."), "", "");
    spec.claim_mappings = mappings;
    let run_res = sup
        .parse_external_go_test_stream(&mut Cursor::new(&stream), &spec)
        .expect("parse external batch");
    assert_eq!(run_res.domain_verdict, DomainVerdict::Fail);
    assert_eq!(run_res.unmapped_claims.len(), 1);

    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("b.go", "package b\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("b.go", "package b\n// ok\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["example.com/batch/TestLeaf1"]);

    let mut out_satisfied = e.make_impl_outcome(
        "run-r32-gate-ok",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["example.com/batch/TestLeaf1"]),
    );
    out_satisfied.implementation.as_mut().unwrap().case_claim_links = Some(vec![CaseClaimLink {
        case_id: "example.com/batch/TestLeaf1".to_string(),
        claim_id: "CLAIM-1".to_string(),
        event_id: "evt-1".to_string(),
        satisfied: true,
    }]);
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand,
            &spec_digest,
            m.clone(),
            d.clone(),
            inv.clone(),
            out_satisfied,
        )),
        GateStatus::Eligible,
        REASON_OK,
    );
    contract_registry::record_subcheck(
        "R32",
        "claim_mapping_propagated_and_verified",
        "5 unambiguous claim mappings exposed by adapter/supervisor and satisfied CaseClaimLink accepted by gate.Evaluator",
    );

    let mut out = e.make_impl_outcome(
        "run-r32-gate",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["example.com/batch/TestLeaf1"]),
    );
    out.implementation.as_mut().unwrap().case_claim_links = Some(vec![CaseClaimLink {
        case_id: "example.com/batch/TestLeaf1".to_string(),
        claim_id: "CLAIM-1".to_string(),
        event_id: "evt-1".to_string(),
        satisfied: false,
    }]);
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, out))
            .status,
        GateStatus::Eligible
    );
    contract_registry::record_subcheck(
        "R32",
        "unmapped_or_failed_claim_blocks",
        "open unmapped CLAIM-6 blocks Supervisor and unsatisfied CaseClaimLink blocks gate.Evaluator",
    );

    contract_registry::record_scenario(
        "R32",
        "batch yields 5 mapped + 1 open claim and blocks in both Supervisor and gate.Evaluator",
    );
}

// R33: Dynamic suite auto-enrolls new child via separated ExpectedPackages/ExpectedScope and blocks dropped inherited case.
#[test]
fn test_r33_dynamic_suite_single_run_and_incomplete_blocks() {
    let adapter = Arc::new(GoTestAdapterImpl::new());
    let sup = Supervisor::new(Arc::clone(&adapter) as Arc<dyn GoTestAdapter>);
    let cache_tmp = TempDir::new().unwrap();
    let build_cache = cache_tmp
        .path()
        .join("tier1")
        .join("contract-r33")
        .join("gocache");
    fs::create_dir_all(&build_cache).unwrap();
    let cache_str = build_cache.to_string_lossy().into_owned();

    let dyn_mod = write_temp_go_module(
        "example.com/dynmod",
        &[(
            "dyn_test.go",
            r#"package dynmod
import "testing"
func TestDynamic(t *testing.T) {
	for _, name := range []string{"case_a", "case_b", "case_new"} {
		t.Run(name, func(t *testing.T) {})
	}
}
"#,
        )],
    );
    let mut ok_spec = default_run_spec("run-r33-ok", dyn_mod.path(), "contract-r33", &cache_str);
    ok_spec.timeout_ms = 90_000;
    ok_spec.expected_packages = vec!["example.com/dynmod".to_string()];
    ok_spec.expected_scope = vec![
        "example.com/dynmod/TestDynamic/case_a".to_string(),
        "example.com/dynmod/TestDynamic/case_b".to_string(),
    ];
    let ok_res = sup
        .run_go_test(&ok_spec, &["./...".to_string()])
        .expect("dynamic suite");
    assert_eq!(ok_res.domain_verdict, DomainVerdict::Pass);

    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("d.go", "package d\n")]);
    let cand1 = commit_files(&e.repo_dir, "cand adds dynamic child", &[("d.go", "package d\n// +case_new\n")]);
    let m1 = e.make_manifest(&cand1);
    let d1 = e.make_diff(&base, &cand1);
    let inv1 = e.default_inventory(&[
        "example.com/dynmod/TestDynamic/case_a",
        "example.com/dynmod/TestDynamic/case_b",
    ]);
    let mut out1 = e.make_impl_outcome(
        "run-r33-add",
        &cand1,
        Some(&m1),
        &spec_digest,
        ok_res.observed_cases,
    );
    out1.implementation.as_mut().unwrap().expected_scope = Some(vec![
        "example.com/dynmod".to_string(),
        "example.com/dynmod/TestDynamic/case_a".to_string(),
        "example.com/dynmod/TestDynamic/case_b".to_string(),
    ]);
    let res_add = e.evaluator.evaluate(&e.base_gate_input(
        &base,
        &cand1,
        &spec_digest,
        m1.clone(),
        d1.clone(),
        inv1.clone(),
        out1,
    ));
    assert_gate_status(&res_add, GateStatus::Eligible, REASON_OK);
    let next_inv = res_add.receipt.as_ref().unwrap().next_inventory.clone();
    assert!(next_inv
        .cases
        .iter()
        .any(|c| c.id == "example.com/dynmod/TestDynamic/case_new"));
    contract_registry::record_subcheck(
        "R33",
        "dynamic_child_added_auto_enrolled",
        "separated ExpectedPackages + ExpectedScope accepted new dynamic child case_new and auto-enrolled it into NextInventory",
    );

    // Step 2: drop inherited case_a -> blocked in both Supervisor and Evaluator.
    let dyn_drop_mod = write_temp_go_module(
        "example.com/dynmod",
        &[(
            "dyn_test.go",
            r#"package dynmod
import "testing"
func TestDynamic(t *testing.T) {
	for _, name := range []string{"case_b", "case_new"} {
		t.Run(name, func(t *testing.T) {})
	}
}
"#,
        )],
    );
    let mut drop_spec = default_run_spec(
        "run-r33-drop-inherited",
        dyn_drop_mod.path(),
        "contract-r33",
        &cache_str,
    );
    drop_spec.timeout_ms = 90_000;
    drop_spec.expected_packages = vec!["example.com/dynmod".to_string()];
    drop_spec.expected_scope = vec![
        "example.com/dynmod/TestDynamic/case_a".to_string(),
        "example.com/dynmod/TestDynamic/case_b".to_string(),
        "example.com/dynmod/TestDynamic/case_new".to_string(),
    ];
    let drop_res = sup
        .run_go_test(&drop_spec, &["./...".to_string()])
        .expect("dynamic drop suite");
    assert_eq!(drop_res.domain_verdict, DomainVerdict::Fail);

    let cand2 = commit_files(&e.repo_dir, "cand drops case_a", &[("d.go", "package d\n// -case_a\n")]);
    let m2 = e.make_manifest(&cand2);
    let d2 = e.make_diff(&cand1, &cand2);
    let mut out2 = e.make_impl_outcome(
        "run-r33-drop-gate",
        &cand2,
        Some(&m2),
        &spec_digest,
        drop_res.observed_cases,
    );
    out2.domain_verdict = DomainVerdict::Pass;
    out2.implementation.as_mut().unwrap().expected_scope = Some(vec!["example.com/dynmod".to_string()]);
    assert_gate_status(
        &e.evaluator
            .evaluate(&e.base_gate_input(&cand1, &cand2, &spec_digest, m2, d2, next_inv, out2)),
        GateStatus::Failed,
        REASON_REQUIRED_CASE_MISSING,
    );
    contract_registry::record_subcheck(
        "R33",
        "inherited_case_dropped_blocks",
        "dropping inherited case_a blocked in both Supervisor (via ExpectedScope) and gate.Evaluator (via NextInventory)",
    );

    // Absent/empty ExpectedScope blocks Evaluator.
    let mut no_scope_out = e.make_impl_outcome(
        "run-r33-noscope",
        &cand1,
        Some(&m1),
        &spec_digest,
        e.passing_obs(&[
            "example.com/dynmod/TestDynamic/case_a",
            "example.com/dynmod/TestDynamic/case_b",
        ]),
    );
    no_scope_out.implementation.as_mut().unwrap().expected_scope = None;
    assert_ne!(
        e.evaluator
            .evaluate(&e.base_gate_input(&base, &cand1, &spec_digest, m1, d1, inv1, no_scope_out))
            .status,
        GateStatus::Eligible
    );

    // Missing partition and incomplete package flagged.
    let incomplete_stream = [
        r#"{"Action":"start","Package":"example.com/dynmod"}"#,
        r#"{"Action":"run","Package":"example.com/dynmod","Test":"TestDynamic"}"#,
        r#"{"Action":"run","Package":"example.com/dynmod","Test":"TestDynamic/case_a"}"#,
    ]
    .join("\n")
        + "\n";
    let inc_parsed = adapter
        .parse_stream(
            &mut Cursor::new(incomplete_stream),
            &GoTestParseOptions {
                platform: test_platform(),
                purpose: "contract".to_string(),
                independent_observer: true,
                expected_packages: vec![
                    "example.com/dynmod".to_string(),
                    "example.com/dynmod/partition2".to_string(),
                ],
                expected_cases: Vec::new(),
                pre_declared_platforms: BTreeMap::new(),
                claim_mappings: BTreeMap::new(),
            },
        )
        .expect("parse incomplete stream");
    assert!(inc_parsed.early_exit_pkgs.len() >= 2);

    contract_registry::record_scenario(
        "R33",
        "dynamic Go suite auto-enrolled new child via separated ExpectedPackages/ExpectedScope, blocked dropped inherited case, absent ExpectedScope, missing partition, and missing terminal event",
    );
}

// R36: Subject kind separation, shared header validation, and admission/v1 inventory binding.
#[test]
fn test_r36_subject_kind_separation_shared_header_and_admission_binding() {
    let e = TestEnv::new();
    let spec_digest = sha256_hex(b"spec-v1");
    let base = commit_files(&e.repo_dir, "base", &[("x.go", "package x\n")]);
    let cand = commit_files(&e.repo_dir, "cand", &[("x.go", "package x\n// ok\n")]);
    let m = e.make_manifest(&cand);
    let d = e.make_diff(&base, &cand);
    let inv = e.default_inventory(&["pkg/TestX"]);

    let mut design_out = e.make_impl_outcome(
        "run-r36-design",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestX"]),
    );
    design_out.subject_kind = SubjectKind::Design;
    design_out.implementation = None;
    design_out.design = Some(DesignOutcomePayload {
        statement_id: "stmt-1".to_string(),
        target_digest: sha256_hex(b"target"),
        domain_digest: sha256_hex(b"domain"),
        transitive_deps: None,
        qualification_digest: sha256_hex(b"qual"),
        proof_or_model_digest: String::new(),
        observed_solver_verdict: String::new(),
    });
    assert_gate_status(
        &e.evaluator.evaluate(&e.base_gate_input(
            &base,
            &cand,
            &spec_digest,
            m.clone(),
            d.clone(),
            inv.clone(),
            design_out,
        )),
        GateStatus::PolicyViolation,
        REASON_SUBJECT_KIND_MISMATCH,
    );

    let valid_impl = e.make_impl_outcome(
        "run-r36-valid",
        &cand,
        Some(&m),
        &spec_digest,
        e.passing_obs(&["pkg/TestX"]),
    );
    let valid_bytes = serde_json::to_vec(&valid_impl).unwrap();
    validate_verifier_outcome(&valid_bytes, &e.pol.salt, &valid_impl.observable_inputs_digest)
        .expect("valid impl outcome");

    let mut obj: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();
    obj.as_object_mut().unwrap().remove("execution_error");
    assert!(validate_verifier_outcome(&serde_json::to_vec(&obj).unwrap(), &e.pol.salt, "").is_err());

    obj.as_object_mut()
        .unwrap()
        .insert("execution_error".to_string(), serde_json::Value::Null);
    obj.as_object_mut().unwrap().remove("salt");
    assert!(validate_verifier_outcome(&serde_json::to_vec(&obj).unwrap(), &e.pol.salt, "").is_err());

    obj.as_object_mut().unwrap().insert(
        "salt".to_string(),
        serde_json::Value::String(e.pol.salt.clone()),
    );
    obj.as_object_mut().unwrap().insert(
        "schema_version".to_string(),
        serde_json::Value::String("oath.verifier/v1.0".to_string()),
    );
    assert!(validate_verifier_outcome(&serde_json::to_vec(&obj).unwrap(), &e.pol.salt, "").is_err());

    obj.as_object_mut().unwrap().insert(
        "schema_version".to_string(),
        serde_json::Value::String(oath_core::types::SCHEMA_VERSION_VERIFIER_OUTCOME.to_string()),
    );
    obj.as_object_mut().unwrap().remove("domain_verdict");
    assert!(validate_verifier_outcome(&serde_json::to_vec(&obj).unwrap(), &e.pol.salt, "").is_err());

    let res_valid = e
        .evaluator
        .evaluate(&e.base_gate_input(&base, &cand, &spec_digest, m, d, inv, valid_impl));
    assert_gate_status(&res_valid, GateStatus::Eligible, REASON_OK);
    let rec_bytes = serde_json::to_vec(res_valid.receipt.as_ref().unwrap()).unwrap();
    validate_admission_receipt(&rec_bytes).expect("validate_admission_receipt");

    contract_registry::record_scenario(
        "R36",
        "design-for-impl rejected, missing domain_verdict/execution_error/salt/legacy schema rejected, complete inventory bound and validated in admission/v1",
    );
}
