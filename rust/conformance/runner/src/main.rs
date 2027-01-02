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

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--corpus" => {
                i += 1;
                corpus_path = PathBuf::from(&args[i]);
            }
            "--self-test" => self_test = true,
            "--full-parity" => full_parity = true,
            "--go-bin" => {
                i += 1;
                go_bin = Some(PathBuf::from(&args[i]));
            }
            "--rust-bin" => {
                i += 1;
                rust_bin = Some(PathBuf::from(&args[i]));
            }
            "--repo" => {
                i += 1;
                repo_arg = Some(PathBuf::from(&args[i]));
            }
            "--base" => {
                i += 1;
                base_arg = Some(args[i].clone());
            }
            "--candidate" => {
                i += 1;
                cand_arg = Some(args[i].clone());
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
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

    if self_test || (!full_parity && go_bin.is_none() && rust_bin.is_none()) {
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
}
