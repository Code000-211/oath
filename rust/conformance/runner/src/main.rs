mod perf;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use git_core::{DiffBackendPolicy, GitSession};
use oath_core::{
    classify_change, ClassifyChangeOptions, PolicyLoadStatus, PolicyResolutionMode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use tempfile::TempDir;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusEntry {
    pub name: String,
    pub description: String,
    pub object_format: String,
    pub base: String,
    pub candidate: String,
    pub cli_exit_code: i32,
    pub cli_stdout: String,
    pub cli_json: Option<Value>,
    pub internal: InternalExport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaterializedCase {
    pub name: String,
    pub description: String,
    pub repo_dir: String,
    pub base: String,
    pub candidate: String,
    pub object_format: String,
    #[serde(default)]
    pub extra_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternalExport {
    #[serde(default)]
    pub base_commit: String,
    #[serde(default)]
    pub candidate_commit: String,
    pub policy_load_status: String,
    #[serde(default)]
    pub policy_digest: String,
    #[serde(default)]
    pub policy_error: String,
    #[serde(default)]
    pub manifest: Option<ManifestExport>,
    #[serde(default)]
    pub manifest_canonical_base64: String,
    #[serde(default)]
    pub manifest_digest: String,
    #[serde(default)]
    pub tree_content_canonical_base64: String,
    #[serde(default)]
    pub tree_content_digest: String,
    #[serde(default)]
    pub manifest_error: String,
    #[serde(default)]
    pub manifest_error_status: String,
    #[serde(default)]
    pub manifest_error_reason: String,
    #[serde(default)]
    pub diff_entries: Vec<RawDiffExport>,
    #[serde(default)]
    pub diff_canonical_base64: String,
    #[serde(default)]
    pub diff_digest: String,
    #[serde(default)]
    pub classification: Option<ClassificationExport>,
    #[serde(default)]
    pub sanitized_findings: Vec<DiagnosticFindingExport>,
    #[serde(default)]
    pub resolve_error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestExport {
    pub schema_version: String,
    #[serde(default)]
    pub commit_oid: String,
    pub tree_oid: String,
    #[serde(default)]
    pub entries: Vec<ManifestEntryExport>,
    #[serde(default)]
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntryExport {
    pub path_base64: String,
    pub git_mode: String,
    pub object_type: String,
    pub sha256: String,
    #[serde(default)]
    pub submodule_oid: String,
    #[serde(default)]
    pub lfs_pointer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDiffExport {
    pub status: String,
    pub old_path_base64: String,
    pub new_path_base64: String,
    pub old_mode: String,
    pub new_mode: String,
    pub old_oid: String,
    pub new_oid: String,
    pub symlink_target_base64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationExport {
    pub class: String,
    pub diff_digest: String,
    #[serde(default)]
    pub touched_zones: Option<Vec<String>>,
    #[serde(default)]
    pub spec_paths_touched: Option<Vec<String>>,
    #[serde(default)]
    pub control_paths_touched: Option<Vec<String>>,
    #[serde(default)]
    pub prohibited_findings: Option<Vec<DiagnosticFindingExport>>,
    #[serde(default)]
    pub review_reasons: Option<Vec<OpenDecisionExport>>,
    #[serde(default)]
    pub platform_collisions: Option<Vec<String>>,
    #[serde(default)]
    pub escaping_symlinks: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticFindingExport {
    pub reason_code: String,
    #[serde(default)]
    pub case_id: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub counterexample: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenDecisionExport {
    pub id: String,
    pub kind: String,
    pub summary: String,
    #[serde(default)]
    pub scope: String,
    pub reason_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliObservation {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mismatch {
    pub field: String,
    pub expected: String,
    pub actual: String,
}

impl std::fmt::Display for Mismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: expected={}, actual={}",
            self.field, self.expected, self.actual
        )
    }
}

pub fn compare_cli_outputs(expected: &CliObservation, actual: &CliObservation) -> Vec<Mismatch> {
    let mut mismatches = Vec::new();
    if expected.exit_code != actual.exit_code {
        mismatches.push(Mismatch {
            field: "cli.exit_code".into(),
            expected: expected.exit_code.to_string(),
            actual: actual.exit_code.to_string(),
        });
    }
    if expected.stdout != actual.stdout {
        mismatches.push(Mismatch {
            field: "cli.stdout_bytes".into(),
            expected: expected.stdout.clone(),
            actual: actual.stdout.clone(),
        });
    }
    match (
        serde_json::from_str::<Value>(expected.stdout.trim()),
        serde_json::from_str::<Value>(actual.stdout.trim()),
    ) {
        (Ok(ev), Ok(av)) => {
            compare_json_fields("cli.json", &ev, &av, &mut mismatches);
        }
        (Err(e1), Ok(_)) => mismatches.push(Mismatch {
            field: "cli.json_parse".into(),
            expected: format!("err({e1})"),
            actual: "ok".into(),
        }),
        (Ok(_), Err(e2)) => mismatches.push(Mismatch {
            field: "cli.json_parse".into(),
            expected: "ok".into(),
            actual: format!("err({e2})"),
        }),
        (Err(_), Err(_)) => {}
    }
    mismatches
}

fn compare_json_fields(prefix: &str, expected: &Value, actual: &Value, out: &mut Vec<Mismatch>) {
    if expected == actual {
        return;
    }
    match (expected, actual) {
        (Value::Object(em), Value::Object(am)) => {
            let mut keys: BTreeMap<&str, ()> = BTreeMap::new();
            for k in em.keys() {
                keys.insert(k.as_str(), ());
            }
            for k in am.keys() {
                keys.insert(k.as_str(), ());
            }
            for k in keys.keys() {
                let path = format!("{prefix}.{k}");
                match (em.get(*k), am.get(*k)) {
                    (Some(ev), Some(av)) => compare_json_fields(&path, ev, av, out),
                    (Some(ev), None) => out.push(Mismatch {
                        field: path,
                        expected: ev.to_string(),
                        actual: "<missing>".into(),
                    }),
                    (None, Some(av)) => out.push(Mismatch {
                        field: path,
                        expected: "<missing>".into(),
                        actual: av.to_string(),
                    }),
                    (None, None) => {}
                }
            }
        }
        _ => out.push(Mismatch {
            field: prefix.to_string(),
            expected: expected.to_string(),
            actual: actual.to_string(),
        }),
    }
}

pub fn compare_internal_exports(expected: &InternalExport, actual: &InternalExport) -> Vec<Mismatch> {
    let mut m = Vec::new();
    macro_rules! cmp_field {
        ($name:expr, $e:expr, $a:expr) => {
            if $e != $a {
                m.push(Mismatch {
                    field: $name.to_string(),
                    expected: format!("{:?}", $e),
                    actual: format!("{:?}", $a),
                });
            }
        };
    }

    cmp_field!("internal.base_commit", expected.base_commit, actual.base_commit);
    cmp_field!("internal.candidate_commit", expected.candidate_commit, actual.candidate_commit);
    cmp_field!("internal.policy_load_status", expected.policy_load_status, actual.policy_load_status);
    cmp_field!("internal.policy_digest", expected.policy_digest, actual.policy_digest);
    cmp_field!("internal.manifest_digest", expected.manifest_digest, actual.manifest_digest);
    cmp_field!(
        "internal.manifest_canonical_base64",
        expected.manifest_canonical_base64,
        actual.manifest_canonical_base64
    );
    cmp_field!("internal.tree_content_digest", expected.tree_content_digest, actual.tree_content_digest);
    cmp_field!(
        "internal.tree_content_canonical_base64",
        expected.tree_content_canonical_base64,
        actual.tree_content_canonical_base64
    );
    cmp_field!(
        "internal.manifest_error_status",
        expected.manifest_error_status,
        actual.manifest_error_status
    );
    cmp_field!(
        "internal.manifest_error_reason",
        expected.manifest_error_reason,
        actual.manifest_error_reason
    );

    match (&expected.manifest, &actual.manifest) {
        (Some(em), Some(am)) => {
            cmp_field!("internal.manifest.schema_version", em.schema_version, am.schema_version);
            cmp_field!("internal.manifest.commit_oid", em.commit_oid, am.commit_oid);
            cmp_field!("internal.manifest.tree_oid", em.tree_oid, am.tree_oid);
            cmp_field!("internal.manifest.digest", em.digest, am.digest);
            if em.entries.len() != am.entries.len() {
                cmp_field!("internal.manifest.entries.len", em.entries.len(), am.entries.len());
            }
            for (idx, (ee, ae)) in em.entries.iter().zip(am.entries.iter()).enumerate() {
                cmp_field!(format!("internal.manifest.entries[{idx}].path_base64"), ee.path_base64, ae.path_base64);
                cmp_field!(format!("internal.manifest.entries[{idx}].git_mode"), ee.git_mode, ae.git_mode);
                cmp_field!(format!("internal.manifest.entries[{idx}].object_type"), ee.object_type, ae.object_type);
                cmp_field!(format!("internal.manifest.entries[{idx}].sha256"), ee.sha256, ae.sha256);
                cmp_field!(format!("internal.manifest.entries[{idx}].submodule_oid"), ee.submodule_oid, ae.submodule_oid);
                cmp_field!(format!("internal.manifest.entries[{idx}].lfs_pointer"), ee.lfs_pointer, ae.lfs_pointer);
            }
        }
        (e, a) => {
            if e.is_some() != a.is_some() {
                cmp_field!("internal.manifest.present", e.is_some(), a.is_some());
            }
        }
    }

    cmp_field!("internal.diff_digest", expected.diff_digest, actual.diff_digest);
    cmp_field!(
        "internal.diff_canonical_base64",
        expected.diff_canonical_base64,
        actual.diff_canonical_base64
    );
    if expected.diff_entries.len() != actual.diff_entries.len() {
        cmp_field!("internal.diff_entries.len", expected.diff_entries.len(), actual.diff_entries.len());
    }
    for (idx, (ed, ad)) in expected.diff_entries.iter().zip(actual.diff_entries.iter()).enumerate() {
        cmp_field!(format!("internal.diff_entries[{idx}].status"), ed.status, ad.status);
        cmp_field!(format!("internal.diff_entries[{idx}].old_path_base64"), ed.old_path_base64, ad.old_path_base64);
        cmp_field!(format!("internal.diff_entries[{idx}].new_path_base64"), ed.new_path_base64, ad.new_path_base64);
        cmp_field!(format!("internal.diff_entries[{idx}].old_mode"), ed.old_mode, ad.old_mode);
        cmp_field!(format!("internal.diff_entries[{idx}].new_mode"), ed.new_mode, ad.new_mode);
        cmp_field!(format!("internal.diff_entries[{idx}].old_oid"), ed.old_oid, ad.old_oid);
        cmp_field!(format!("internal.diff_entries[{idx}].new_oid"), ed.new_oid, ad.new_oid);
        cmp_field!(
            format!("internal.diff_entries[{idx}].symlink_target_base64"),
            ed.symlink_target_base64,
            ad.symlink_target_base64
        );
    }

    match (&expected.classification, &actual.classification) {
        (Some(ec), Some(ac)) => {
            cmp_field!("internal.classification.class", ec.class, ac.class);
            cmp_field!("internal.classification.diff_digest", ec.diff_digest, ac.diff_digest);
            cmp_field!("internal.classification.touched_zones", ec.touched_zones, ac.touched_zones);
            cmp_field!("internal.classification.spec_paths_touched", ec.spec_paths_touched, ac.spec_paths_touched);
            cmp_field!("internal.classification.control_paths_touched", ec.control_paths_touched, ac.control_paths_touched);
            cmp_field!("internal.classification.prohibited_findings", ec.prohibited_findings, ac.prohibited_findings);
            cmp_field!("internal.classification.review_reasons", ec.review_reasons, ac.review_reasons);
            cmp_field!("internal.classification.platform_collisions", ec.platform_collisions, ac.platform_collisions);
            cmp_field!("internal.classification.escaping_symlinks", ec.escaping_symlinks, ac.escaping_symlinks);
        }
        (e, a) => {
            if e.is_some() != a.is_some() {
                cmp_field!("internal.classification.present", e.is_some(), a.is_some());
            }
        }
    }

    cmp_field!("internal.sanitized_findings", expected.sanitized_findings, actual.sanitized_findings);
    m
}

/// Evaluates a fixture directly through the embedded Rust libraries (`git-core` + `oath-core`)
/// and produces an `InternalExport` matching the Go exporter's schema.
pub fn export_via_rust_library(
    repo: &Path,
    base_rev: &str,
    cand_rev: &str,
    diff_backend: DiffBackendPolicy,
) -> (InternalExport, Option<CliObservation>) {
    let mut out = InternalExport {
        base_commit: String::new(),
        candidate_commit: String::new(),
        policy_load_status: "absent".to_string(),
        policy_digest: String::new(),
        policy_error: String::new(),
        manifest: None,
        manifest_canonical_base64: String::new(),
        manifest_digest: String::new(),
        tree_content_canonical_base64: String::new(),
        tree_content_digest: String::new(),
        manifest_error: String::new(),
        manifest_error_status: String::new(),
        manifest_error_reason: String::new(),
        diff_entries: Vec::new(),
        diff_canonical_base64: String::new(),
        diff_digest: String::new(),
        classification: None,
        sanitized_findings: Vec::new(),
        resolve_error: String::new(),
    };

    let sess = match GitSession::open(repo) {
        Ok(s) => s,
        Err(e) => {
            out.resolve_error = e.to_string();
            return (out, None);
        }
    };
    let cand_oid = match sess.resolve_rev_cli(cand_rev) {
        Ok(oid) => oid,
        Err(e) => {
            out.resolve_error = e.to_string();
            return (out, None);
        }
    };
    out.candidate_commit = cand_oid.to_hex_string();

    let base_oid = if base_rev.is_empty() {
        cand_oid
    } else {
        match sess.resolve_rev_cli(base_rev) {
            Ok(oid) => oid,
            Err(e) => {
                out.resolve_error = e.to_string();
                return (out, None);
            }
        }
    };
    out.base_commit = base_oid.to_hex_string();

    let cand_snap = match sess.open_commit(cand_oid) {
        Ok(s) => s,
        Err(e) => {
            out.manifest_error = e.to_string();
            return (out, None);
        }
    };

    let base_snap_res = if base_oid == cand_oid {
        Ok(cand_snap)
    } else {
        sess.open_commit(base_oid)
    };

    let Ok(base_snap) = base_snap_res else {
        let base_err = base_snap_res.unwrap_err();
        out.policy_load_status = "unreadable".to_string();
        out.policy_error = base_err.to_string();
        if let Ok(bm) = oath_core::build_source_manifest(&sess, &cand_snap, false, false) {
            out.manifest = Some(serde_json::from_value(serde_json::to_value(&bm.manifest).unwrap()).unwrap());
            out.manifest_canonical_base64 = BASE64_STANDARD.encode(&bm.manifest_canonical_bytes);
            out.manifest_digest = bm.manifest_digest;
            out.tree_content_canonical_base64 = BASE64_STANDARD.encode(&bm.tree_content_canonical_bytes);
            out.tree_content_digest = bm.tree_content_digest;
        }
        out.resolve_error = base_err.to_string();
        return (out, None);
    };

    // Inspect base policy status first so manifest errors still record policy_load_status/digest.
    let pol_status = oath_core::load_base_policy(&sess, &base_snap);
    out.policy_load_status = pol_status.as_label().to_string();
    if let PolicyLoadStatus::Loaded(ref p) = pol_status {
        out.policy_digest = p.digest.clone();
    }

    match classify_change(
        &sess,
        &base_snap,
        &cand_snap,
        ClassifyChangeOptions {
            diff_backend,
            policy_mode: PolicyResolutionMode::ModeACompat,
        },
    ) {
        Ok(report) => {
            out.manifest = Some(
                serde_json::from_value(serde_json::to_value(&report.manifest.manifest).unwrap())
                    .unwrap(),
            );
            out.manifest_canonical_base64 =
                BASE64_STANDARD.encode(&report.manifest.manifest_canonical_bytes);
            out.manifest_digest = report.manifest.manifest_digest.clone();
            out.tree_content_canonical_base64 =
                BASE64_STANDARD.encode(&report.manifest.tree_content_canonical_bytes);
            out.tree_content_digest = report.manifest.tree_content_digest.clone();

            out.diff_entries = report
                .diff
                .entries
                .iter()
                .map(|d| RawDiffExport {
                    status: d.raw.status.clone(),
                    old_path_base64: BASE64_STANDARD.encode(&d.raw.old_path),
                    new_path_base64: BASE64_STANDARD.encode(&d.raw.new_path),
                    old_mode: d.raw.old_mode.clone(),
                    new_mode: d.raw.new_mode.clone(),
                    old_oid: d.raw.old_oid.clone(),
                    new_oid: d.raw.new_oid.clone(),
                    symlink_target_base64: BASE64_STANDARD.encode(&d.raw.symlink_target),
                })
                .collect();
            out.diff_canonical_base64 = BASE64_STANDARD.encode(&report.diff.diff_canonical_bytes);
            out.diff_digest = report.diff.diff_digest.clone();
            out.classification = Some(
                serde_json::from_value(serde_json::to_value(&report.classification).unwrap())
                    .unwrap(),
            );
            out.sanitized_findings = report
                .sanitized_findings
                .iter()
                .map(|f| serde_json::from_value(serde_json::to_value(f).unwrap()).unwrap())
                .collect();

            let sum = report.to_cli_summary();
            let raw = serde_json::to_vec(&sum).unwrap();
            let canon = oath_core::canonicalize_json(&raw).unwrap();
            let cli_obs = CliObservation {
                exit_code: sum.status.exit_code().as_i32(),
                stdout: format!("{}\n", String::from_utf8(canon).unwrap()),
                stderr: String::new(),
            };
            (out, Some(cli_obs))
        }
        Err(err) => {
            let (st, rc, _) = err.gate_details(
                oath_core::GateStatus::Inconclusive,
                oath_core::REASON_INFRA_FAULT,
            );
            out.manifest_error = err.to_string();
            out.manifest_error_status = st.as_str().to_string();
            out.manifest_error_reason = rc.to_string();
            (out, None)
        }
    }
}

pub fn run_oath_cli(bin: &Path, repo: &Path, base: &str, candidate: &str) -> Result<CliObservation, String> {
    if !bin.is_absolute() {
        return Err(format!("executable path must be absolute: {}", bin.display()));
    }
    let output = Command::new(bin)
        .args([
            "check",
            "--classify-only",
            "--repo",
            &repo.to_string_lossy(),
            "--base",
            base,
            "--candidate",
            candidate,
            "--json",
        ])
        .output()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    Ok(CliObservation {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn conformance_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("conformance dir")
        .to_path_buf()
}

fn default_corpus_path() -> PathBuf {
    conformance_dir().join("fixtures").join("corpus.json")
}

fn exporter_script_path() -> PathBuf {
    conformance_dir().join("exporter").join("export_go.py")
}

fn materialize_fixtures(dest: &Path) -> Result<Vec<MaterializedCase>, String> {
    let out = Command::new("python3")
        .arg(exporter_script_path())
        .arg("--materialize-only")
        .arg(dest)
        .output()
        .map_err(|e| format!("spawn export_go.py: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "export_go.py --materialize-only failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("parse materialized cases: {e}"))
}

fn run_mutation_self_tests(corpus: &[CorpusEntry]) -> Result<(), String> {
    let base_case = corpus
        .iter()
        .find(|c| c.name == "ordinary_edit")
        .ok_or_else(|| "ordinary_edit fixture missing".to_string())?;
    assert_eq!(base_case.cli_exit_code, 0);

    let mut mutated_mode = base_case.internal.clone();
    mutated_mode.manifest.as_mut().unwrap().entries[0].git_mode = "100755".into();
    let mm = compare_internal_exports(&base_case.internal, &mutated_mode);
    if !mm.iter().any(|x| x.field.contains(".git_mode")) {
        return Err(format!("mode mutation not caught: {mm:?}"));
    }

    let cli_exp = CliObservation {
        exit_code: base_case.cli_exit_code,
        stdout: base_case.cli_stdout.clone(),
        stderr: String::new(),
    };
    let cli_mut_reason = CliObservation {
        exit_code: 0,
        stdout: base_case.cli_stdout.replace("\"reason\":\"ok\"", "\"reason\":\"mutated_reason\""),
        stderr: String::new(),
    };
    let mr = compare_cli_outputs(&cli_exp, &cli_mut_reason);
    if !mr.iter().any(|x| x.field == "cli.json.reason") {
        return Err(format!("reason mutation not caught: {mr:?}"));
    }

    let mut mutated_digest = base_case.internal.clone();
    mutated_digest.manifest_digest = "0".repeat(64);
    let md = compare_internal_exports(&base_case.internal, &mutated_digest);
    if !md.iter().any(|x| x.field == "internal.manifest_digest") {
        return Err(format!("digest mutation not caught: {md:?}"));
    }

    let mut mutated_td = base_case.internal.clone();
    mutated_td.tree_content_digest = "1".repeat(64);
    let mtd = compare_internal_exports(&base_case.internal, &mutated_td);
    if !mtd.iter().any(|x| x.field == "internal.tree_content_digest") {
        return Err(format!("tree_content_digest mutation not caught: {mtd:?}"));
    }

    let mut mutated_dd = base_case.internal.clone();
    mutated_dd.diff_digest = "2".repeat(64);
    let mdd = compare_internal_exports(&base_case.internal, &mutated_dd);
    if !mdd.iter().any(|x| x.field == "internal.diff_digest") {
        return Err(format!("diff_digest mutation not caught: {mdd:?}"));
    }

    Ok(())
}

pub fn run_full_corpus_parity(
    corpus: &[CorpusEntry],
    go_bin: Option<&Path>,
    rust_bin: Option<&Path>,
) -> Result<usize, Vec<String>> {
    let tmp = TempDir::new().map_err(|e| vec![format!("tempdir: {e}")])?;
    let materialized = materialize_fixtures(tmp.path()).map_err(|e| vec![e])?;
    let mut errors = Vec::new();
    let mut checked = 0;

    for expected in corpus {
        let Some(mat) = materialized.iter().find(|m| m.name == expected.name) else {
            errors.push(format!("{}: missing from materialized fixtures", expected.name));
            continue;
        };
        let repo = Path::new(&mat.repo_dir);
        let expected_cli = CliObservation {
            exit_code: expected.cli_exit_code,
            stdout: expected.cli_stdout.clone(),
            stderr: String::new(),
        };

        // 1. Embedded Rust Library (Auto + ReferenceOnly) vs Go internal exporter + CLI
        for backend in [DiffBackendPolicy::Auto, DiffBackendPolicy::ReferenceOnly] {
            let (rs_internal, rs_lib_cli) =
                export_via_rust_library(repo, &mat.base, &mat.candidate, backend);
            for mm in compare_internal_exports(&expected.internal, &rs_internal) {
                errors.push(format!("{} [rust-lib/{backend:?}]: {mm}", expected.name));
            }
            if let Some(lib_cli) = rs_lib_cli {
                for mm in compare_cli_outputs(&expected_cli, &lib_cli) {
                    errors.push(format!("{} [rust-lib-cli/{backend:?}]: {mm}", expected.name));
                }
            }
        }

        // 2. Live Go CLI (if provided) vs pinned corpus
        if let Some(gb) = go_bin {
            match run_oath_cli(gb, repo, &mat.base, &mat.candidate) {
                Ok(go_obs) => {
                    for mm in compare_cli_outputs(&expected_cli, &go_obs) {
                        errors.push(format!("{} [go-cli]: {mm}", expected.name));
                    }
                }
                Err(e) => errors.push(format!("{} [go-cli]: {e}", expected.name)),
            }
        }

        // 3. Live Rust CLI (if provided) vs pinned corpus & Go CLI
        if let Some(rb) = rust_bin {
            match run_oath_cli(rb, repo, &mat.base, &mat.candidate) {
                Ok(rs_obs) => {
                    for mm in compare_cli_outputs(&expected_cli, &rs_obs) {
                        errors.push(format!("{} [rust-cli]: {mm}", expected.name));
                    }
                }
                Err(e) => errors.push(format!("{} [rust-cli]: {e}", expected.name)),
            }
        }

        checked += 1;
    }

    if errors.is_empty() {
        Ok(checked)
    } else {
        Err(errors)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut corpus_path = default_corpus_path();
    let mut self_test = false;
    let mut full_parity = false;
    let mut go_bin: Option<PathBuf> = None;
    let mut rust_bin: Option<PathBuf> = None;
    let mut repo_arg: Option<PathBuf> = None;
    let mut base_arg: Option<String> = None;
    let mut cand_arg: Option<String> = None;
    let mut verify_r19_ledger: Option<PathBuf> = None;
    let mut export_contracts_csv: Option<PathBuf> = None;
    let mut export_contracts_json: Option<PathBuf> = None;
    let mut revision_arg: Option<String> = None;
    let mut profile_arg: Option<String> = None;
    let mut platform_arg: Option<String> = None;
    let mut verifier_arg: Option<String> = None;
    let mut perf_trials = false;
    let mut perf_json: Option<PathBuf> = None;
    let mut perf_iters: usize = 15;
    let mut perf_warmups: usize = 3;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--corpus" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --corpus");
                    return ExitCode::from(2);
                }
                corpus_path = PathBuf::from(&args[i]);
            }
            "--self-test" => self_test = true,
            "--full-parity" => full_parity = true,
            "--go-bin" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --go-bin");
                    return ExitCode::from(2);
                }
                go_bin = Some(PathBuf::from(&args[i]));
            }
            "--rust-bin" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --rust-bin");
                    return ExitCode::from(2);
                }
                rust_bin = Some(PathBuf::from(&args[i]));
            }
            "--repo" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --repo");
                    return ExitCode::from(2);
                }
                repo_arg = Some(PathBuf::from(&args[i]));
            }
            "--base" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --base");
                    return ExitCode::from(2);
                }
                base_arg = Some(args[i].clone());
            }
            "--candidate" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --candidate");
                    return ExitCode::from(2);
                }
                cand_arg = Some(args[i].clone());
            }
            "--verify-r19-ledger" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --verify-r19-ledger");
                    return ExitCode::from(2);
                }
                verify_r19_ledger = Some(PathBuf::from(&args[i]));
            }
            "--export-contracts-csv" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --export-contracts-csv");
                    return ExitCode::from(2);
                }
                export_contracts_csv = Some(PathBuf::from(&args[i]));
            }
            "--export-contracts-json" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --export-contracts-json");
                    return ExitCode::from(2);
                }
                export_contracts_json = Some(PathBuf::from(&args[i]));
            }
            "--revision" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --revision");
                    return ExitCode::from(2);
                }
                revision_arg = Some(args[i].clone());
            }
            "--profile" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --profile");
                    return ExitCode::from(2);
                }
                profile_arg = Some(args[i].clone());
            }
            "--platform" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --platform");
                    return ExitCode::from(2);
                }
                platform_arg = Some(args[i].clone());
            }
            "--verifier" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --verifier");
                    return ExitCode::from(2);
                }
                verifier_arg = Some(args[i].clone());
            }
            "--perf-trials" => perf_trials = true,
            "--perf-json" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --perf-json");
                    return ExitCode::from(2);
                }
                perf_json = Some(PathBuf::from(&args[i]));
            }
            "--perf-iters" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --perf-iters");
                    return ExitCode::from(2);
                }
                perf_iters = match args[i].parse::<usize>() {
                    Ok(v) if v >= 1 => v,
                    _ => {
                        eprintln!("invalid value for --perf-iters: {}", args[i]);
                        return ExitCode::from(2);
                    }
                };
            }
            "--perf-warmups" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --perf-warmups");
                    return ExitCode::from(2);
                }
                perf_warmups = match args[i].parse::<usize>() {
                    Ok(v) => v,
                    Err(_) => {
                        eprintln!("invalid value for --perf-warmups: {}", args[i]);
                        return ExitCode::from(2);
                    }
                };
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if (export_contracts_csv.is_some() || export_contracts_json.is_some())
        && verify_r19_ledger.is_none()
    {
        eprintln!("--export-contracts-csv and --export-contracts-json require --verify-r19-ledger");
        return ExitCode::from(2);
    }

    if perf_trials {
        let cfg = perf::PerfConfig {
            go_bin: go_bin.clone(),
            rust_bin: rust_bin.clone(),
            iters: perf_iters,
            warmups: perf_warmups,
            json_out: perf_json,
        };
        if let Err(err) = perf::run_perf_trials(&cfg) {
            eprintln!("PERF TRIALS FAILED: {err}");
            return ExitCode::from(1);
        }
        if verify_r19_ledger.is_none() && !self_test && !full_parity {
            return ExitCode::SUCCESS;
        }
    }

    if let Some(ledger_path) = verify_r19_ledger.as_deref() {
        let catalog_path = default_scenarios_json_path();
        let meta = R19EvidenceMeta {
            revision: revision_arg.unwrap_or_else(default_git_revision),
            profile: profile_arg.unwrap_or_else(|| "rust-full".to_string()),
            platform: platform_arg
                .unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)),
            verifier: verifier_arg.unwrap_or_else(|| "oath-conformance".to_string()),
        };
        match evaluate_r19_ledger_file(ledger_path, &catalog_path, &meta) {
            Ok(report) => {
                if let Some(csv_path) = export_contracts_csv.as_deref()
                    && let Err(e) = write_contracts_csv(csv_path, &report)
                {
                    eprintln!("failed to write contracts CSV {}: {e}", csv_path.display());
                    return ExitCode::from(1);
                }
                if let Some(json_path) = export_contracts_json.as_deref()
                    && let Err(e) = write_contracts_json(json_path, &report)
                {
                    eprintln!("failed to write contracts JSON {}: {e}", json_path.display());
                    return ExitCode::from(1);
                }
                if !report.complete {
                    eprintln!(
                        "R19 FULL CONTRACT COMPLETENESS FAILED: {}/{} scenarios ({}/{} Core + {}/{} Phase 3/4), {}/{} required subchecks\n  missing_scenarios: {:?}\n  missing_subchecks: {:?}",
                        report.executed_total,
                        report.total,
                        report.executed_core,
                        report.core_total,
                        report.executed_phase34,
                        report.total - report.core_total,
                        report.passed_subchecks,
                        report.total_subchecks,
                        report.missing_scenarios,
                        report.missing_subchecks
                    );
                    return ExitCode::from(1);
                }
                println!(
                    "R19 FULL CONTRACT COMPLETENESS PASSED: {}/{} scenarios ({} Core + {} Phase 3/4) and {}/{} required subchecks executed with passing observations",
                    report.executed_total,
                    report.total,
                    report.executed_core,
                    report.executed_phase34,
                    report.passed_subchecks,
                    report.total_subchecks
                );
            }
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        }
        if !self_test
            && !full_parity
            && !(go_bin.is_some()
                && rust_bin.is_some()
                && repo_arg.is_some()
                && base_arg.is_some()
                && cand_arg.is_some())
        {
            return ExitCode::SUCCESS;
        }
    }

    let load_corpus = || -> Result<Vec<CorpusEntry>, ExitCode> {
        let raw = std::fs::read_to_string(&corpus_path).map_err(|e| {
            eprintln!("failed to read corpus {}: {e}", corpus_path.display());
            ExitCode::from(2)
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            eprintln!("failed to parse corpus {}: {e}", corpus_path.display());
            ExitCode::from(2)
        })
    };

    if self_test || (!full_parity && go_bin.is_none() && rust_bin.is_none() && verify_r19_ledger.is_none()) {
        let corpus = match load_corpus() {
            Ok(c) => c,
            Err(code) => return code,
        };
        if let Err(e) = run_mutation_self_tests(&corpus) {
            eprintln!("self-test FAILED: {e}");
            return ExitCode::from(1);
        }
        println!(
            "oath-conformance self-test PASSED ({} fixtures loaded; mode/reason/digest mutations caught)",
            corpus.len()
        );
    }

    if full_parity {
        let corpus = match load_corpus() {
            Ok(c) => c,
            Err(code) => return code,
        };
        match run_full_corpus_parity(&corpus, go_bin.as_deref(), rust_bin.as_deref()) {
            Ok(n) => {
                println!(
                    "FULL 3-WAY PARITY PASSED: {n}/{n} fixtures matched byte-for-byte across Go reference, Rust embedded library (Auto + ReferenceOnly), Go CLI, and Rust CLI!"
                );
            }
            Err(errs) => {
                eprintln!("FULL PARITY FAILED ({} mismatches):", errs.len());
                for e in errs.iter().take(40) {
                    eprintln!("  - {e}");
                }
                return ExitCode::from(1);
            }
        }
        return ExitCode::SUCCESS;
    }

    if let (Some(gb), Some(rb), Some(repo), Some(b), Some(c)) =
        (go_bin, rust_bin, repo_arg, base_arg, cand_arg)
    {
        let go_obs = match run_oath_cli(&gb, &repo, &b, &c) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("go-bin error: {e}");
                return ExitCode::from(2);
            }
        };
        let rs_obs = match run_oath_cli(&rb, &repo, &b, &c) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("rust-bin error: {e}");
                return ExitCode::from(2);
            }
        };
        let mismatches = compare_cli_outputs(&go_obs, &rs_obs);
        if !mismatches.is_empty() {
            eprintln!("CLI parity mismatch:");
            for mm in &mismatches {
                eprintln!("  - {mm}");
            }
            return ExitCode::from(1);
        }
        println!("CLI parity PASSED (exit={}, bytes={})", go_obs.exit_code, go_obs.stdout.len());
    }

    ExitCode::SUCCESS
}

fn default_scenarios_json_path() -> PathBuf {
    conformance_dir()
        .parent()
        .expect("rust dir")
        .parent()
        .expect("repo root")
        .join("tests")
        .join("contract")
        .join("scenarios.json")
}

#[derive(Debug, Clone, Deserialize)]
struct ScenarioCatalog {
    schema_version: String,
    #[allow(dead_code)]
    spec_source: String,
    #[allow(dead_code)]
    spec_version: String,
    total_scenarios: usize,
    core_scenarios: usize,
    scenarios: Vec<ScenarioEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct ScenarioEntry {
    id: String,
    #[allow(dead_code)]
    spec_line: usize,
    gate: String,
    core_required: bool,
    scenario: String,
    required_observation: String,
    #[serde(default)]
    required_subchecks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct R19LedgerEntry {
    kind: String,
    id: String,
    #[serde(default)]
    subcheck: String,
    detail: String,
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
struct R19CompletenessSummary {
    executed_total: usize,
    total: usize,
    executed_core: usize,
    executed_phase34: usize,
    passed_subchecks: usize,
    total_subchecks: usize,
}

fn validate_r19_catalog(cat: &ScenarioCatalog) -> Result<usize, String> {
    if cat.schema_version != "oath.scenarios/v1" {
        return Err(format!("unexpected schema_version {:?}", cat.schema_version));
    }
    if cat.scenarios.len() != 64 || cat.total_scenarios != 64 {
        return Err(format!(
            "expected 64 total scenarios, got total={} len={}",
            cat.total_scenarios,
            cat.scenarios.len()
        ));
    }
    let mut core_count = 0usize;
    let mut total_subchecks = 0usize;
    for (i, s) in cat.scenarios.iter().enumerate() {
        let want_id = format!("R{:02}", i + 1);
        if s.id != want_id {
            return Err(format!(
                "scenario[{i}] id={:?}, want sequential {want_id:?}",
                s.id
            ));
        }
        if s.scenario.trim().is_empty() {
            return Err(format!("scenario {} has empty description", s.id));
        }
        if s.required_observation.trim().is_empty() {
            return Err(format!("scenario {} has empty required_observation", s.id));
        }
        if s.gate.trim().is_empty() {
            return Err(format!("scenario {} has empty gate", s.id));
        }
        let mut seen = std::collections::BTreeSet::new();
        for sub in &s.required_subchecks {
            if sub.trim().is_empty() {
                return Err(format!("scenario {} has empty required_subcheck", s.id));
            }
            if !seen.insert(sub.as_str()) {
                return Err(format!(
                    "scenario {} has duplicate required_subcheck {:?}",
                    s.id, sub
                ));
            }
            total_subchecks += 1;
        }
        if s.core_required {
            core_count += 1;
        }
    }
    if core_count != 38 || cat.core_scenarios != 38 {
        return Err(format!(
            "expected 38 Core scenarios, got header={} actual={core_count}",
            cat.core_scenarios
        ));
    }
    if total_subchecks != 22 {
        return Err(format!(
            "expected 22 required subchecks in scenarios.json, got {total_subchecks}"
        ));
    }
    Ok(total_subchecks)
}

pub const SCHEMA_VERSION_CONTRACTS_EVIDENCE: &str = "oath.contracts-evidence/v1";

#[derive(Debug, Clone)]
struct R19EvidenceMeta {
    revision: String,
    profile: String,
    platform: String,
    verifier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct R19EvidenceRow {
    scenario_id: String,
    gate: String,
    core_required: bool,
    required_subchecks: Vec<String>,
    rust_status: String,
    executed_observations: usize,
    passed_subchecks: usize,
    revision: String,
    profile: String,
    platform: String,
    verifier: String,
    evidence_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct R19ContractsReport {
    schema_version: String,
    revision: String,
    profile: String,
    platform: String,
    verifier: String,
    executed_total: usize,
    total: usize,
    executed_core: usize,
    core_total: usize,
    executed_phase34: usize,
    passed_subchecks: usize,
    total_subchecks: usize,
    complete: bool,
    missing_scenarios: Vec<String>,
    missing_subchecks: Vec<String>,
    scenarios: Vec<R19EvidenceRow>,
}

fn default_git_revision() -> String {
    let repo_root = conformance_dir()
        .parent()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf);
    let Some(root) = repo_root else {
        return "unknown".to_string();
    };
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        let mut out = String::with_capacity(field.len() + 2);
        out.push('"');
        for ch in field.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
        out
    } else {
        field.to_string()
    }
}

fn write_contracts_csv(path: &Path, report: &R19ContractsReport) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let mut csv = String::from(
        "scenario_id,gate,core_required,required_subchecks,rust_status,executed_observations,passed_subchecks,revision,profile,platform,verifier,evidence_detail\n",
    );
    for row in &report.scenarios {
        let subs = row.required_subchecks.join(";");
        let fields = [
            row.scenario_id.as_str(),
            row.gate.as_str(),
            if row.core_required { "true" } else { "false" },
            subs.as_str(),
            row.rust_status.as_str(),
        ];
        for f in fields {
            csv.push_str(&csv_escape(f));
            csv.push(',');
        }
        csv.push_str(&row.executed_observations.to_string());
        csv.push(',');
        csv.push_str(&row.passed_subchecks.to_string());
        csv.push(',');
        let tail = [
            row.revision.as_str(),
            row.profile.as_str(),
            row.platform.as_str(),
            row.verifier.as_str(),
            row.evidence_detail.as_str(),
        ];
        for (idx, f) in tail.iter().enumerate() {
            if idx > 0 {
                csv.push(',');
            }
            csv.push_str(&csv_escape(f));
        }
        csv.push('\n');
    }
    std::fs::write(path, csv).map_err(|e| format!("write {}: {e}", path.display()))
}

fn write_contracts_json(path: &Path, report: &R19ContractsReport) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let mut raw = serde_json::to_vec_pretty(report)
        .map_err(|e| format!("serialize contracts JSON: {e}"))?;
    raw.push(b'\n');
    std::fs::write(path, raw).map_err(|e| format!("write {}: {e}", path.display()))
}

fn evaluate_r19_ledger_file(
    ledger_path: &Path,
    catalog_path: &Path,
    meta: &R19EvidenceMeta,
) -> Result<R19ContractsReport, String> {
    let raw_cat = std::fs::read(catalog_path)
        .map_err(|e| format!("read {}: {e}", catalog_path.display()))?;
    let catalog: ScenarioCatalog = oath_evidence::decode_strict_json(&raw_cat)
        .map_err(|e| format!("decode {}: {e}", catalog_path.display()))?;
    let total_subchecks = validate_r19_catalog(&catalog)
        .map_err(|e| format!("invalid {}: {e}", catalog_path.display()))?;

    let by_id: BTreeMap<&str, &ScenarioEntry> = catalog
        .scenarios
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();

    let raw_ledger = std::fs::read_to_string(ledger_path)
        .map_err(|e| format!("read ledger {}: {e}", ledger_path.display()))?;

    let mut obs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut subs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (line_no, line) in raw_ledger.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry: R19LedgerEntry = serde_json::from_str(trimmed)
            .map_err(|e| format!("parse ledger line {}: {e}", line_no + 1))?;
        let Some(sc) = by_id.get(entry.id.as_str()) else {
            return Err(format!(
                "ledger line {}: unknown scenario ID {:?}",
                line_no + 1,
                entry.id
            ));
        };
        if entry.detail.trim().is_empty() {
            continue;
        }
        match entry.kind.as_str() {
            "scenario" => {
                obs.entry(entry.id).or_default().push(entry.detail);
            }
            "subcheck" => {
                if !sc.required_subchecks.iter().any(|s| s == &entry.subcheck) {
                    return Err(format!(
                        "ledger line {}: scenario {} subcheck {:?} not declared in scenarios.json",
                        line_no + 1,
                        entry.id,
                        entry.subcheck
                    ));
                }
                subs.entry(entry.id)
                    .or_default()
                    .insert(entry.subcheck, entry.detail);
            }
            other => {
                return Err(format!(
                    "ledger line {}: unknown ledger entry kind {other:?}",
                    line_no + 1
                ));
            }
        }
    }

    let mut missing = Vec::new();
    let mut missing_subs = Vec::new();
    let mut rows = Vec::with_capacity(catalog.scenarios.len());
    let mut executed = 0usize;
    let mut executed_core = 0usize;
    let mut executed_phase34 = 0usize;
    let mut passed_subchecks = 0usize;
    let total = catalog.scenarios.len();
    let core_total = catalog.core_scenarios;

    for s in &catalog.scenarios {
        let obs_list = obs.get(&s.id);
        let obs_count = obs_list.map_or(0, Vec::len);
        let has_obs = obs_count > 0;
        if !has_obs {
            missing.push(s.id.clone());
        }
        let mut sc_passed_subs = 0usize;
        let mut sc_missing_subs = Vec::new();
        for sub in &s.required_subchecks {
            let ok = subs
                .get(&s.id)
                .and_then(|m| m.get(sub))
                .is_some_and(|v| !v.is_empty());
            if ok {
                passed_subchecks += 1;
                sc_passed_subs += 1;
            } else {
                missing_subs.push(format!("{}.{}", s.id, sub));
                sc_missing_subs.push(sub.clone());
            }
        }
        let row_ok = has_obs && sc_missing_subs.is_empty();
        if row_ok {
            executed += 1;
            if s.core_required {
                executed_core += 1;
            } else {
                executed_phase34 += 1;
            }
        }

        let evidence_detail = if row_ok {
            obs_list
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_else(|| "passed".to_string())
        } else {
            let mut parts = Vec::new();
            if !has_obs {
                parts.push("missing scenario observation".to_string());
            }
            if !sc_missing_subs.is_empty() {
                parts.push(format!("missing subchecks: {}", sc_missing_subs.join(",")));
            }
            parts.join("; ")
        };

        rows.push(R19EvidenceRow {
            scenario_id: s.id.clone(),
            gate: s.gate.clone(),
            core_required: s.core_required,
            required_subchecks: s.required_subchecks.clone(),
            rust_status: if row_ok {
                "passed".to_string()
            } else {
                "unverified".to_string()
            },
            executed_observations: obs_count,
            passed_subchecks: sc_passed_subs,
            revision: meta.revision.clone(),
            profile: meta.profile.clone(),
            platform: meta.platform.clone(),
            verifier: meta.verifier.clone(),
            evidence_detail,
        });
    }

    let complete = missing.is_empty()
        && missing_subs.is_empty()
        && executed == total
        && executed_core == core_total
        && passed_subchecks == total_subchecks;

    Ok(R19ContractsReport {
        schema_version: SCHEMA_VERSION_CONTRACTS_EVIDENCE.to_string(),
        revision: meta.revision.clone(),
        profile: meta.profile.clone(),
        platform: meta.platform.clone(),
        verifier: meta.verifier.clone(),
        executed_total: executed,
        total,
        executed_core,
        core_total,
        executed_phase34,
        passed_subchecks,
        total_subchecks,
        complete,
        missing_scenarios: missing,
        missing_subchecks: missing_subs,
        scenarios: rows,
    })
}

#[cfg(test)]
fn verify_r19_ledger_file(
    ledger_path: &Path,
    catalog_path: &Path,
) -> Result<R19CompletenessSummary, String> {
    let meta = R19EvidenceMeta {
        revision: "test".to_string(),
        profile: "rust-full".to_string(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        verifier: "oath-conformance".to_string(),
    };
    let report = evaluate_r19_ledger_file(ledger_path, catalog_path, &meta)?;
    if !report.complete {
        return Err(format!(
            "R19 FULL CONTRACT COMPLETENESS FAILED: {}/{} scenarios ({}/{} Core + {}/{} Phase 3/4), {}/{} required subchecks\n  missing_scenarios: {:?}\n  missing_subchecks: {:?}",
            report.executed_total,
            report.total,
            report.executed_core,
            report.core_total,
            report.executed_phase34,
            report.total - report.core_total,
            report.passed_subchecks,
            report.total_subchecks,
            report.missing_scenarios,
            report.missing_subchecks
        ));
    }
    Ok(R19CompletenessSummary {
        executed_total: report.executed_total,
        total: report.total,
        executed_core: report.executed_core,
        executed_phase34: report.executed_phase34,
        passed_subchecks: report.passed_subchecks,
        total_subchecks: report.total_subchecks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_loads_and_mutation_checks_catch_all_corruptions() {
        let raw = std::fs::read_to_string(default_corpus_path()).expect("read corpus.json");
        let corpus: Vec<CorpusEntry> = serde_json::from_str(&raw).expect("parse corpus.json");
        assert!(corpus.len() >= 27, "expected full fixture corpus");
        run_mutation_self_tests(&corpus).expect("mutation self-tests must pass");
    }

    #[test]
    fn full_rust_library_parity_against_all_27_go_reference_fixtures() {
        let raw = std::fs::read_to_string(default_corpus_path()).expect("read corpus.json");
        let corpus: Vec<CorpusEntry> = serde_json::from_str(&raw).expect("parse corpus.json");
        let checked = run_full_corpus_parity(&corpus, None, None)
            .unwrap_or_else(|errs| panic!("parity mismatches:\n{}", errs.join("\n")));
        assert_eq!(checked, corpus.len());
    }

    #[test]
    fn rejects_relative_executable_path() {
        let err = run_oath_cli(Path::new("./oath"), Path::new("."), "HEAD", "HEAD").unwrap_err();
        assert!(err.contains("absolute"));
    }

    fn write_synthetic_ledger(
        dir: &TempDir,
        omit_scenario: Option<&str>,
        omit_subcheck: Option<(&str, &str)>,
    ) -> PathBuf {
        let catalog_path = default_scenarios_json_path();
        let raw_cat = std::fs::read(&catalog_path).expect("read scenarios.json");
        let cat: ScenarioCatalog =
            oath_evidence::decode_strict_json(&raw_cat).expect("decode scenarios.json");
        let mut lines = String::new();
        for s in &cat.scenarios {
            if omit_scenario != Some(s.id.as_str()) {
                let entry = R19LedgerEntry {
                    kind: "scenario".into(),
                    id: s.id.clone(),
                    subcheck: String::new(),
                    detail: "passed".into(),
                };
                lines.push_str(&serde_json::to_string(&entry).unwrap());
                lines.push('\n');
            }
            for sub in &s.required_subchecks {
                if omit_subcheck != Some((s.id.as_str(), sub.as_str())) {
                    let entry = R19LedgerEntry {
                        kind: "subcheck".into(),
                        id: s.id.clone(),
                        subcheck: sub.clone(),
                        detail: "passed".into(),
                    };
                    lines.push_str(&serde_json::to_string(&entry).unwrap());
                    lines.push('\n');
                }
            }
        }
        let path = dir.path().join("ledger.jsonl");
        std::fs::write(&path, lines).unwrap();
        path
    }

    #[test]
    fn verify_r19_ledger_accepts_complete_64_and_22() {
        let tmp = TempDir::new().unwrap();
        let ledger = write_synthetic_ledger(&tmp, None, None);
        let sum = verify_r19_ledger_file(&ledger, &default_scenarios_json_path())
            .expect("complete ledger must pass");
        assert_eq!(sum.executed_total, 64);
        assert_eq!(sum.total, 64);
        assert_eq!(sum.executed_core, 38);
        assert_eq!(sum.executed_phase34, 26);
        assert_eq!(sum.passed_subchecks, 22);
        assert_eq!(sum.total_subchecks, 22);
    }

    #[test]
    fn verify_r19_ledger_rejects_missing_scenario_and_subcheck() {
        let tmp = TempDir::new().unwrap();
        let missing_sc = write_synthetic_ledger(&tmp, Some("R38"), None);
        let err = verify_r19_ledger_file(&missing_sc, &default_scenarios_json_path()).unwrap_err();
        assert!(err.contains("R38"), "expected R38 in error: {err}");

        let catalog_path = default_scenarios_json_path();
        let cat: ScenarioCatalog =
            oath_evidence::decode_strict_json(&std::fs::read(&catalog_path).unwrap()).unwrap();
        let sub_sc = cat
            .scenarios
            .iter()
            .find(|s| !s.required_subchecks.is_empty())
            .unwrap();
        let sub_name = &sub_sc.required_subchecks[0];
        let missing_sub = write_synthetic_ledger(&tmp, None, Some((&sub_sc.id, sub_name)));
        let err2 = verify_r19_ledger_file(&missing_sub, &catalog_path).unwrap_err();
        assert!(
            err2.contains(&format!("{}.{sub_name}", sub_sc.id)),
            "expected missing subcheck in error: {err2}"
        );
    }

    #[test]
    fn verify_r19_ledger_rejects_unknown_kind_and_scenario() {
        let tmp = TempDir::new().unwrap();
        let bad = tmp.path().join("bad.jsonl");
        std::fs::write(
            &bad,
            "{\"kind\":\"bogus\",\"id\":\"R01\",\"detail\":\"ok\"}\n",
        )
        .unwrap();
        let err = verify_r19_ledger_file(&bad, &default_scenarios_json_path()).unwrap_err();
        assert!(err.contains("unknown ledger entry kind"), "{err}");

        std::fs::write(
            &bad,
            "{\"kind\":\"scenario\",\"id\":\"R99\",\"detail\":\"ok\"}\n",
        )
        .unwrap();
        let err2 = verify_r19_ledger_file(&bad, &default_scenarios_json_path()).unwrap_err();
        assert!(err2.contains("unknown scenario ID"), "{err2}");
    }
}
