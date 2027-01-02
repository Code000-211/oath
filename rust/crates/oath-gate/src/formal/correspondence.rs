//! R30 model-to-implementation correspondence verification and release binary
//! attestations (`release.yml`).
//!
//! Model theorems are strictly scoped to `"model"` and never approve an
//! implementation whose corresponding `formal_fixtures` or `differential_fixtures`
//! are missing or failed, or whose build tags / config flags diverge.

use oath_core::{
    GateStatus, OathError, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_POLICY_VIOLATION,
    REASON_REQUIRED_CASE_FAILED, REASON_REQUIRED_CASE_MISSING,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Default approved protected release workflow paths (R30).
pub const DEFAULT_ALLOWED_WORKFLOW_PATHS: &[&str] = &[".github/workflows/release.yml"];

/// Returns true iff `kind` is an allowed correspondence fixture kind.
pub fn is_allowed_fixture_kind(kind: &str) -> bool {
    matches!(
        kind.trim().to_ascii_lowercase().as_str(),
        "formal_fixtures" | "differential_fixtures"
    )
}

/// One formal or differential fixture execution outcome.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureResult {
    pub id: String,
    pub kind: String, // "formal_fixtures" or "differential_fixtures"
    #[serde(default)]
    pub executed: bool,
    #[serde(default)]
    pub passed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Reference to a verified model theorem and its scope, build tags, and config flags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTheoremRef {
    pub theorem_id: String,
    pub scope: String, // must be "model"
    #[serde(default)]
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config_flags: BTreeMap<String, String>,
    pub outcome_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fixture_ids: Vec<String>,
}

/// Binds a shipped release binary to its checked-out Git tag commit, embedded
/// `GITHUB_SHA`, and exact build tags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAttestation {
    #[serde(default)]
    pub required: bool,
    pub tag_name: String,
    pub tag_commit_oid: String,
    pub embedded_sha: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub build_tags: Vec<String>,
    pub binary_digest: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workflow_path: String,
}

/// Inputs for [`verify_correspondence`] (R30).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrespondenceRequest {
    pub candidate_commit: String,
    #[serde(default)]
    pub model_theorems: Vec<ModelTheoremRef>,
    #[serde(default)]
    pub fixtures: Vec<FixtureResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_fixture_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_workflow_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub implementation_build_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub implementation_config_flags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<ReleaseAttestation>,
}

/// Scoped verification decision returned by [`verify_correspondence`].
/// `model_scope_only` is always `true`: model theorems prove the model only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrespondenceResult {
    pub passed: bool,
    pub model_scope_only: bool,
    pub approved_for_implementation: bool,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_fixtures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_fixtures: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flag_mismatches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub release_mismatches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Enforces R30 correspondence and release binary checks.
pub fn verify_correspondence(
    req: &CorrespondenceRequest,
) -> (CorrespondenceResult, Option<OathError>) {
    let mut res = CorrespondenceResult {
        model_scope_only: true,
        reason_code: REASON_OK.to_string(),
        ..Default::default()
    };

    if !is_commit_oid(&req.candidate_commit) {
        let msg = format!("invalid candidate_commit {:?}", req.candidate_commit);
        res.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
        res.errors.push(msg.clone());
        return (
            res,
            Some(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                msg,
                false,
            )),
        );
    }

    if req.model_theorems.is_empty() {
        let msg = "at least one model theorem reference is required";
        res.reason_code = REASON_REQUIRED_CASE_MISSING.to_string();
        res.errors.push(msg.to_string());
        return (
            res,
            Some(OathError::gate(
                GateStatus::Failed,
                REASON_REQUIRED_CASE_MISSING,
                msg,
                false,
            )),
        );
    }

    let impl_tags = normalize_tags(&req.implementation_build_tags);
    let impl_flags = normalize_flags(&req.implementation_config_flags);

    // 1. Validate model theorems (strictly model-scoped) and check flag/tag parity.
    let mut has_failed_theorem = false;
    for thm in &req.model_theorems {
        if thm.theorem_id.trim().is_empty() {
            res.errors
                .push("model theorem missing theorem_id".to_string());
            continue;
        }
        if !thm.scope.trim().eq_ignore_ascii_case("model") {
            res.errors.push(format!(
                "theorem {:?} scope {:?} rejected (must be strictly \"model\")",
                thm.theorem_id, thm.scope
            ));
        }
        if !thm.passed {
            has_failed_theorem = true;
            res.errors
                .push(format!("model theorem {:?} did not pass", thm.theorem_id));
        }
        if !is_lower_hex_64(&thm.outcome_digest) {
            res.errors.push(format!(
                "model theorem {:?} missing valid 64-hex outcome_digest",
                thm.theorem_id
            ));
        }

        let model_tags = normalize_tags(&thm.build_tags);
        if model_tags != impl_tags {
            let msg = format!(
                "theorem {:?} build_tags {model_tags:?} != implementation build_tags {impl_tags:?}",
                thm.theorem_id
            );
            res.flag_mismatches.push(msg.clone());
            res.errors.push(msg);
        }

        let model_flags = normalize_flags(&thm.config_flags);
        for d in diff_flags(&model_flags, &impl_flags) {
            let msg = format!("theorem {:?} config_flag mismatch: {d}", thm.theorem_id);
            res.flag_mismatches.push(msg.clone());
            res.errors.push(msg);
        }
    }

    // 2. Validate fixtures (a passing model theorem NEVER discharges missing or failed fixtures).
    if req.fixtures.is_empty() {
        let msg = "missing implementation fixtures: model theorem alone cannot approve implementation";
        res.missing_fixtures.push("<none_provided>".to_string());
        res.errors.push(msg.to_string());
    }
    let mut seen_fixtures: BTreeMap<String, &FixtureResult> = BTreeMap::new();
    for fx in &req.fixtures {
        let id = fx.id.trim();
        if id.is_empty() {
            res.errors.push("fixture missing id".to_string());
            continue;
        }
        if !is_allowed_fixture_kind(&fx.kind) {
            res.errors.push(format!(
                "fixture {id:?} has unsupported kind {:?}",
                fx.kind
            ));
            continue;
        }
        if seen_fixtures.contains_key(id) {
            res.errors.push(format!("duplicate fixture id {id:?}"));
            continue;
        }
        seen_fixtures.insert(id.to_string(), fx);
        if !fx.executed {
            res.missing_fixtures.push(id.to_string());
            res.errors
                .push(format!("fixture {id:?} was not executed"));
            continue;
        }
        if !fx.passed {
            res.failed_fixtures.push(id.to_string());
            res.errors
                .push(format!("fixture {id:?} failed: {}", fx.reason));
        }
    }
    for req_id in &req.required_fixture_ids {
        let req_id = req_id.trim();
        if req_id.is_empty() {
            res.errors
                .push("empty entry in required_fixture_ids".to_string());
            continue;
        }
        let ok = seen_fixtures.get(req_id).is_some_and(|fx| fx.executed);
        if !ok && !res.missing_fixtures.iter().any(|m| m == req_id) {
            res.missing_fixtures.push(req_id.to_string());
            res.errors
                .push(format!("required fixture {req_id:?} missing or not executed"));
        }
    }

    // Enforce explicit theorem-to-fixture bindings (P1-12).
    let mut all_have_explicit_bindings = true;
    for thm in &req.model_theorems {
        if thm.fixture_ids.is_empty() {
            all_have_explicit_bindings = false;
            if req.model_theorems.len() > 1 {
                let msg = format!(
                    "theorem {:?} missing explicit fixture_ids binding (required when multiple theorems are verified)",
                    thm.theorem_id
                );
                res.missing_fixtures
                    .push(format!("{}:<unbound>", thm.theorem_id));
                res.errors.push(msg);
            }
            continue;
        }
        for fx_id in &thm.fixture_ids {
            let fx_id = fx_id.trim();
            if fx_id.is_empty() {
                res.errors.push(format!(
                    "theorem {:?} has empty fixture_id binding",
                    thm.theorem_id
                ));
                continue;
            }
            match seen_fixtures.get(fx_id) {
                Some(fx) if fx.executed => {
                    if !fx.passed && !res.failed_fixtures.iter().any(|f| f == fx_id) {
                        res.failed_fixtures.push(fx_id.to_string());
                    }
                }
                _ => {
                    if !res.missing_fixtures.iter().any(|m| m == fx_id) {
                        res.missing_fixtures.push(fx_id.to_string());
                    }
                    res.errors.push(format!(
                        "theorem {:?} bound fixture {fx_id:?} missing or not executed",
                        thm.theorem_id
                    ));
                }
            }
        }
    }
    if !all_have_explicit_bindings && req.model_theorems.len() == 1 {
        let has_non_empty_req = req
            .required_fixture_ids
            .iter()
            .any(|r| !r.trim().is_empty());
        if !has_non_empty_req {
            res.missing_fixtures
                .push("<unbound_required_fixtures>".to_string());
            res.errors.push(
                "missing required_fixture_ids or explicit theorem fixture_ids binding".to_string(),
            );
        }
    }

    // 3. Validate release binary attestation (release.yml).
    if let Some(rel) = req.release.as_ref().filter(|r| release_has_content(r)) {
        let allowed_workflows_owned = normalize_tags(&req.allowed_workflow_paths);
        let allowed_workflows: Vec<&str> = if allowed_workflows_owned.is_empty() {
            DEFAULT_ALLOWED_WORKFLOW_PATHS.to_vec()
        } else {
            allowed_workflows_owned.iter().map(String::as_str).collect()
        };
        if let Err(msg) = validate_workflow_path(&rel.workflow_path, &allowed_workflows) {
            res.release_mismatches.push(msg.clone());
            res.errors.push(msg);
        }
        if rel.tag_name.trim().is_empty() {
            let msg = "release attestation missing tag_name".to_string();
            res.release_mismatches.push(msg.clone());
            res.errors.push(msg);
        }
        if !is_commit_oid(&rel.tag_commit_oid) || rel.tag_commit_oid != req.candidate_commit {
            let msg = format!(
                "release tag commit {:?} does not match candidate_commit {:?}",
                rel.tag_commit_oid, req.candidate_commit
            );
            res.release_mismatches.push(msg.clone());
            res.errors.push(msg);
        }
        if !is_commit_oid(&rel.embedded_sha) || rel.embedded_sha != req.candidate_commit {
            let msg = format!(
                "release embedded GITHUB_SHA {:?} does not match candidate_commit {:?}",
                rel.embedded_sha, req.candidate_commit
            );
            res.release_mismatches.push(msg.clone());
            res.errors.push(msg);
        }
        let rel_tags = normalize_tags(&rel.build_tags);
        if rel_tags != impl_tags {
            let msg = format!(
                "release build_tags {rel_tags:?} != implementation build_tags {impl_tags:?}"
            );
            res.release_mismatches.push(msg.clone());
            res.errors.push(msg);
        }
        if !is_lower_hex_64(&rel.binary_digest) {
            let msg = "release attestation missing valid 64-hex binary_digest".to_string();
            res.release_mismatches.push(msg.clone());
            res.errors.push(msg);
        }
    }

    res.failed_fixtures.sort();
    res.missing_fixtures.sort();

    if !res.errors.is_empty() {
        let (status, reason) = if !res.failed_fixtures.is_empty() || has_failed_theorem {
            (GateStatus::Failed, REASON_REQUIRED_CASE_FAILED)
        } else if !res.missing_fixtures.is_empty() {
            (GateStatus::Failed, REASON_REQUIRED_CASE_MISSING)
        } else {
            (GateStatus::PolicyViolation, REASON_POLICY_VIOLATION)
        };
        res.passed = false;
        res.approved_for_implementation = false;
        res.reason_code = reason.to_string();
        let err = OathError::gate(status, reason, res.errors.join("; "), false);
        return (res, Some(err));
    }

    res.passed = true;
    res.approved_for_implementation = true;
    res.reason_code = REASON_OK.to_string();
    (res, None)
}

fn validate_workflow_path(raw: &str, allowed: &[&str]) -> Result<(), String> {
    let wf = raw.trim();
    if wf.is_empty() {
        return Err(format!(
            "release attestation missing workflow_path (expected one of {allowed:?})"
        ));
    }
    if wf.contains('\\')
        || wf.starts_with('/')
        || wf.contains("..")
        || posix_clean(wf) != wf
    {
        return Err(format!(
            "release workflow_path {raw:?} is not a clean relative path"
        ));
    }
    if allowed.contains(&wf) {
        return Ok(());
    }
    Err(format!(
        "release workflow_path {wf:?} is not in approved protected workflow allowlist {allowed:?}"
    ))
}

fn posix_clean(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let rooted = p.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = stack.last()
                && last != ".."
            {
                stack.pop();
                continue;
            }
            if !rooted {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    if stack.is_empty() {
        if rooted {
            "/".to_string()
        } else {
            ".".to_string()
        }
    } else if rooted {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

fn release_has_content(rel: &ReleaseAttestation) -> bool {
    rel.required
        || !rel.tag_name.is_empty()
        || !rel.tag_commit_oid.is_empty()
        || !rel.embedded_sha.is_empty()
        || !rel.build_tags.is_empty()
        || !rel.binary_digest.is_empty()
        || !rel.workflow_path.is_empty()
}

fn normalize_tags(tags: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = tags
        .iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
        .map(ToString::to_string)
        .collect();
    set.into_iter().collect()
}

fn normalize_flags(flags: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    flags
        .iter()
        .filter_map(|(k, v)| {
            let nk = k.trim();
            if nk.is_empty() {
                None
            } else {
                Some((nk.to_string(), v.trim().to_string()))
            }
        })
        .collect()
}

fn diff_flags(
    model_flags: &BTreeMap<String, String>,
    impl_flags: &BTreeMap<String, String>,
) -> Vec<String> {
    let keys: BTreeSet<&str> = model_flags
        .keys()
        .chain(impl_flags.keys())
        .map(String::as_str)
        .collect();
    let mut diffs = Vec::new();
    for k in keys {
        match (model_flags.get(k), impl_flags.get(k)) {
            (Some(mv), None) => diffs.push(format!(
                "flag {k:?}={mv:?} present in model but missing in implementation"
            )),
            (None, Some(iv)) => diffs.push(format!(
                "flag {k:?}={iv:?} present in implementation but absent in model"
            )),
            (Some(mv), Some(iv)) if mv != iv => {
                diffs.push(format!("flag {k:?} model={mv:?} vs implementation={iv:?}"))
            }
            _ => {}
        }
    }
    diffs
}

fn is_commit_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::jcs::sha256_hex;

    fn valid_request() -> CorrespondenceRequest {
        let commit = "0123456789abcdef0123456789abcdef01234567".to_string();
        let mut flags = BTreeMap::new();
        flags.insert("strict_mode".into(), "true".into());
        flags.insert("max_depth".into(), "64".into());
        CorrespondenceRequest {
            candidate_commit: commit.clone(),
            model_theorems: vec![ModelTheoremRef {
                theorem_id: "Spec.guard_sound".into(),
                scope: "model".into(),
                passed: true,
                build_tags: vec!["purego".into(), "release".into()],
                config_flags: flags.clone(),
                outcome_digest: sha256_hex(b"model-outcome-1"),
                fixture_ids: Vec::new(),
            }],
            fixtures: vec![
                FixtureResult {
                    id: "fx.formal.1".into(),
                    kind: "formal_fixtures".into(),
                    executed: true,
                    passed: true,
                    reason: String::new(),
                },
                FixtureResult {
                    id: "fx.diff.1".into(),
                    kind: "differential_fixtures".into(),
                    executed: true,
                    passed: true,
                    reason: String::new(),
                },
            ],
            required_fixture_ids: vec!["fx.formal.1".into(), "fx.diff.1".into()],
            allowed_workflow_paths: Vec::new(),
            implementation_build_tags: vec!["release".into(), "purego".into()],
            implementation_config_flags: flags,
            release: Some(ReleaseAttestation {
                required: true,
                tag_name: "v1.0.0".into(),
                tag_commit_oid: commit.clone(),
                embedded_sha: commit,
                build_tags: vec!["purego".into(), "release".into()],
                binary_digest: sha256_hex(b"release-binary"),
                workflow_path: ".github/workflows/release.yml".into(),
            }),
        }
    }

    #[test]
    fn verify_correspondence_valid() {
        let (res, err) = verify_correspondence(&valid_request());
        assert!(err.is_none(), "expected valid pass, got {err:?}");
        assert!(res.passed && res.approved_for_implementation && res.model_scope_only);
    }

    #[test]
    fn model_theorem_cannot_override_fixture_failure() {
        let mut req = valid_request();
        req.fixtures[0].passed = false;
        req.fixtures[0].reason = "assertion mismatch on edge case".into();

        let (res, err) = verify_correspondence(&req);
        assert!(!res.passed && !res.approved_for_implementation);
        assert!(matches!(
            err,
            Some(OathError::Gate {
                reason_code: REASON_REQUIRED_CASE_FAILED,
                ..
            })
        ));
        assert_eq!(res.failed_fixtures, vec!["fx.formal.1"]);
    }

    #[test]
    fn missing_fixtures_and_bad_scope_rejected() {
        let mut no_fx = valid_request();
        no_fx.fixtures.clear();
        let (res, err) = verify_correspondence(&no_fx);
        assert!(err.is_some() && !res.approved_for_implementation);

        let mut miss_fx = valid_request();
        miss_fx.required_fixture_ids.push("fx.formal.missing".into());
        let (res, err) = verify_correspondence(&miss_fx);
        assert!(err.is_some() && res.missing_fixtures.len() == 1);

        let mut bad_scope = valid_request();
        bad_scope.model_theorems[0].scope = "implementation".into();
        let (res, err) = verify_correspondence(&bad_scope);
        assert!(err.is_some() && !res.approved_for_implementation);
    }

    #[test]
    fn flag_and_tag_mismatches_blocked() {
        let mut bad_tags = valid_request();
        bad_tags.implementation_build_tags = vec!["purego".into(), "debug".into()];
        let (res, err) = verify_correspondence(&bad_tags);
        assert!(err.is_some() && !res.approved_for_implementation && !res.flag_mismatches.is_empty());

        let mut bad_flag = valid_request();
        bad_flag
            .implementation_config_flags
            .insert("max_depth".into(), "32".into());
        let (res, err) = verify_correspondence(&bad_flag);
        assert!(err.is_some() && !res.approved_for_implementation && !res.flag_mismatches.is_empty());

        let mut extra_flag = valid_request();
        extra_flag
            .implementation_config_flags
            .insert("unsafe_bypass".into(), "true".into());
        let (res, err) = verify_correspondence(&extra_flag);
        assert!(err.is_some() && !res.approved_for_implementation && !res.flag_mismatches.is_empty());
    }

    #[test]
    fn release_attestation_checks() {
        type ReleaseMutation = (&'static str, fn(&mut ReleaseAttestation));
        let mutations: Vec<ReleaseMutation> = vec![
            ("tag_commit_mismatch", |r| {
                r.tag_commit_oid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()
            }),
            ("embedded_github_sha_mismatch", |r| {
                r.embedded_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()
            }),
            ("release_build_tags_mismatch", |r| {
                r.build_tags = vec!["purego".into(), "release".into(), "extra_unverified".into()]
            }),
            ("missing_binary_digest", |r| {
                r.binary_digest = "not-a-sha256".into()
            }),
            ("missing_tag_name", |r| r.tag_name.clear()),
        ];

        for (name, mutate) in mutations {
            let mut req = valid_request();
            mutate(req.release.as_mut().unwrap());
            let (res, err) = verify_correspondence(&req);
            assert!(
                err.is_some()
                    && !res.passed
                    && !res.approved_for_implementation
                    && !res.release_mismatches.is_empty(),
                "expected release failure for {name}"
            );
        }
    }

    #[test]
    fn p1_12_bindings_and_workflow() {
        let mut no_bind = valid_request();
        no_bind.required_fixture_ids.clear();
        let (res, err) = verify_correspondence(&no_bind);
        assert!(err.is_some() && !res.approved_for_implementation);

        let mut multi_unbound = valid_request();
        multi_unbound.model_theorems.push(ModelTheoremRef {
            theorem_id: "Spec.other_thm".into(),
            scope: "model".into(),
            passed: true,
            build_tags: vec!["purego".into(), "release".into()],
            config_flags: multi_unbound.model_theorems[0].config_flags.clone(),
            outcome_digest: sha256_hex(b"model-outcome-2"),
            fixture_ids: Vec::new(),
        });
        let (res, err) = verify_correspondence(&multi_unbound);
        assert!(err.is_some() && !res.approved_for_implementation);

        let mut multi_bound = multi_unbound;
        multi_bound.model_theorems[0].fixture_ids = vec!["fx.formal.1".into()];
        multi_bound.model_theorems[1].fixture_ids = vec!["fx.diff.1".into()];
        let (res, err) = verify_correspondence(&multi_bound);
        assert!(err.is_none() && res.passed && res.approved_for_implementation);

        let mut missing_bound = multi_bound;
        missing_bound.model_theorems[1].fixture_ids = vec!["fx.nonexistent".into()];
        let (res, err) = verify_correspondence(&missing_bound);
        assert!(err.is_some() && !res.approved_for_implementation);

        for wf in [
            "",
            ".github/workflows/evil.yml",
            "../release.yml",
            "/.github/workflows/release.yml",
            "./.github/workflows/release.yml",
        ] {
            let mut bad_wf = valid_request();
            bad_wf.release.as_mut().unwrap().workflow_path = wf.into();
            let (res, err) = verify_correspondence(&bad_wf);
            assert!(
                err.is_some()
                    && !res.approved_for_implementation
                    && !res.release_mismatches.is_empty(),
                "expected workflow_path {wf:?} rejected"
            );
        }

        let mut custom_wf = valid_request();
        custom_wf.allowed_workflow_paths = vec![".github/workflows/signed-release.yml".into()];
        custom_wf.release.as_mut().unwrap().workflow_path =
            ".github/workflows/signed-release.yml".into();
        let (res, err) = verify_correspondence(&custom_wf);
        assert!(err.is_none() && res.passed);
    }

    #[test]
    fn p2_05_failed_theorem_status() {
        let mut req = valid_request();
        req.model_theorems[0].passed = false;
        let (res, err) = verify_correspondence(&req);
        assert!(!res.passed && !res.approved_for_implementation);
        assert!(matches!(
            err,
            Some(OathError::Gate {
                status: GateStatus::Failed,
                reason_code: REASON_REQUIRED_CASE_FAILED,
                ..
            })
        ));
    }
}
