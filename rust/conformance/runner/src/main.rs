use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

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

    // Compare manifest entries field-by-field so mode/path/sha mutations are explicitly identified.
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

fn default_corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("conformance dir")
        .join("fixtures")
        .join("corpus.json")
}

fn run_mutation_self_tests(corpus: &[CorpusEntry]) -> Result<(), String> {
    let base_case = corpus
        .iter()
        .find(|c| c.name == "ordinary_edit")
        .ok_or_else(|| "ordinary_edit fixture missing".to_string())?;
    assert_eq!(base_case.cli_exit_code, 0);

    // 1. Corrupt a Git mode on an exit-0 fixture -> must fail with git_mode mismatch.
    let mut mutated_mode = base_case.internal.clone();
    mutated_mode.manifest.as_mut().unwrap().entries[0].git_mode = "100755".into();
    let mm = compare_internal_exports(&base_case.internal, &mutated_mode);
    if !mm.iter().any(|x| x.field.contains(".git_mode")) {
        return Err(format!("mode mutation not caught: {mm:?}"));
    }

    // 2. Corrupt a reason on an exit-0 CLI payload -> must fail with reason mismatch.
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

    // 3. Corrupt a manifest digest on an exit-0 fixture -> must fail with digest mismatch.
    let mut mutated_digest = base_case.internal.clone();
    mutated_digest.manifest_digest = "0".repeat(64);
    let md = compare_internal_exports(&base_case.internal, &mutated_digest);
    if !md.iter().any(|x| x.field == "internal.manifest_digest") {
        return Err(format!("digest mutation not caught: {md:?}"));
    }

    // 4. Corrupt tree_content_digest and diff_digest independently.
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut corpus_path = default_corpus_path();
    let mut self_test = false;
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

    if self_test || (go_bin.is_none() && rust_bin.is_none()) {
        let raw = match std::fs::read_to_string(&corpus_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("failed to read corpus {}: {e}", corpus_path.display());
                return ExitCode::from(2);
            }
        };
        let corpus: Vec<CorpusEntry> = match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed to parse corpus {}: {e}", corpus_path.display());
                return ExitCode::from(2);
            }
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
        assert!(corpus.len() >= 26, "expected full fixture corpus");

        // Verify different_commits_same_tree vs equal_commits invariant in Go reference.
        let eq = corpus.iter().find(|c| c.name == "equal_commits").unwrap();
        let st = corpus
            .iter()
            .find(|c| c.name == "different_commits_same_tree")
            .unwrap();
        assert_ne!(
            eq.internal.manifest_digest, st.internal.manifest_digest,
            "distinct commits with same tree MUST have distinct manifest_digest"
        );
        assert_eq!(
            eq.internal.tree_content_digest, st.internal.tree_content_digest,
            "distinct commits with same tree MUST have identical tree_content_digest"
        );
        assert_eq!(
            eq.internal.diff_digest, st.internal.diff_digest,
            "both must have identical empty diff_digest"
        );

        run_mutation_self_tests(&corpus).expect("mutation self-tests must pass");
    }

    #[test]
    fn rejects_relative_executable_path() {
        let err = run_oath_cli(Path::new("./oath"), Path::new("."), "HEAD", "HEAD").unwrap_err();
        assert!(err.contains("absolute"));
    }
}
