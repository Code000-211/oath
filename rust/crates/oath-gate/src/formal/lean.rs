//! Lean 4.37+ version-accurate, theorem-closure-scoped dependency and
//! compiler-attribute auditor (R28).
//!
//! Binds the human-authorized challenge digest (verifying SHA-256 and a required
//! personal SSHSIG signature against `allowed_signers` under `oath-approval-v1`
//! or `oath-spec-v1`), validates `leanchecker` replay and `lean4export`/`comparator`
//! signature matching, and audits transitive axioms, generated declarations, and
//! compiler attributes strictly over the transitive dependency closure of target
//! theorems and signed spec declarations.
//!
//! Note on Lean version accuracy: `Lean.trustCompiler` was removed in Lean 4.35
//! and is never relied upon as the sole soundness check on Lean >= 4.37.0.

use chrono::{DateTime, Utc};
use oath_core::jcs::{canonical_json_and_sha256, sha256_hex};
use oath_core::{
    Counter, DesignOutcomePayload, DomainVerdict, GateStatus, IsolationProperties, IsolationTier,
    NullableError, OathError, SignerIdentity, VerifierOutcome, REASON_HARD_FLOOR_VIOLATION,
    REASON_INCOMPLETE_EXECUTION, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK,
    REASON_POLICY_VIOLATION, REASON_REQUIRED_CASE_FAILED, REASON_REQUIRED_CASE_MISSING,
    REASON_SPEC_MISMATCH, SCHEMA_VERSION_VERIFIER_OUTCOME, SSHSIG_NAMESPACE_APPROVAL,
    SSHSIG_NAMESPACE_SPEC,
};
use oath_evidence::{
    parse_allowed_signers, parse_openssh_public_key, validate_verifier_outcome, verify_sshsig,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Minimum pinned Lean toolchain version required by R28.
pub const MIN_LEAN_VERSION: &str = "4.37.0";

/// Identifies an `AuditSpec` document.
pub const SCHEMA_VERSION_AUDIT_SPEC: &str = "oath.lean-audit-spec/v1";

/// Identifies an `AuditReport` document.
pub const SCHEMA_VERSION_AUDIT_REPORT: &str = "oath.lean-audit-report/v1";

/// Documents the axiom removed in Lean 4.35. Never relied upon here.
pub const REMOVED_AXIOM_TRUST_COMPILER: &str = "Lean.trustCompiler";

/// Unconditionally rejected in every target theorem closure.
pub const AXIOM_SORRY: &str = "sorryAx";

/// Canonical `evidence_kind` for Lean design proofs.
pub const EVIDENCE_KIND_LEAN_PROOF: &str = "lean_proof";

/// Returns a fresh copy of the default allowed Lean axioms.
pub fn default_permitted_axioms() -> Vec<String> {
    vec![
        "propext".to_string(),
        "Quot.sound".to_string(),
        "Classical.choice".to_string(),
    ]
}

/// Strict SSHSIG namespace allowlist for personal human challenge authorization (R28).
pub fn is_allowed_challenge_namespace(ns: &str) -> bool {
    matches!(ns, SSHSIG_NAMESPACE_APPROVAL | SSHSIG_NAMESPACE_SPEC)
}

/// Strict human role allowlist for personal challenge signatures.
pub fn is_allowed_human_role(role: &str) -> bool {
    matches!(
        role.trim().to_ascii_lowercase().as_str(),
        "maintainer" | "owner" | "publisher" | "security" | "reviewer"
    )
}

/// Qualified specification comparator tools.
pub fn is_allowed_comparator_tool(tool: &str) -> bool {
    matches!(tool, "lean4export" | "comparator")
}

fn known_reduction_axiom_kind(ax: &str) -> Option<&'static str> {
    match ax {
        "Lean.ofReduceBool" | "Lean.reduceBool" | "Lean.ofReduceNat" | "Lean.reduceNat" => {
            Some("native_decide")
        }
        "Lean.trustCompiler" => Some("removed_axiom_ref"),
        "Std.Tactic.BVDecide.verify" | "bv_decide.trust" => Some("bv_decide"),
        _ => None,
    }
}

fn is_restricted_attribute(attr: &str) -> bool {
    matches!(
        attr,
        "extern" | "implemented_by" | "csimp" | "export" | "unsafe"
    )
}

/// Configures version, axiom, attribute, and authorization constraints.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanPolicy {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub min_toolchain_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted_axioms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted_attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted_tactic_assumptions: Vec<String>,
    #[serde(default)]
    pub allow_partial_in_closure: bool,
    #[serde(default)]
    pub allow_opaque_in_closure: bool,
    #[serde(default)]
    pub allow_unsafe_in_closure: bool,
    #[serde(default)]
    pub require_personal_sig: bool,
}

/// Describes a single Lean declaration inside a dependency graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclNode {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub axioms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
    #[serde(default)]
    pub is_unsafe: bool,
    #[serde(default)]
    pub is_partial: bool,
    #[serde(default)]
    pub is_opaque: bool,
    #[serde(default)]
    pub is_generated: bool,
    #[serde(default)]
    pub uses_native_decide: bool,
    #[serde(default)]
    pub uses_bv_decide: bool,
    #[serde(default)]
    pub uses_io: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tactics_used: Vec<String>,
    #[serde(default)]
    pub executable_role: bool,
    #[serde(default)]
    pub is_spec_decl: bool,
}

/// Extracted declaration dependency graph for a pinned toolchain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclGraph {
    pub toolchain_version: String,
    #[serde(default)]
    pub decls: BTreeMap<String, DeclNode>,
}

/// Records one concrete violation inside a target theorem closure.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureFinding {
    pub target: String,
    pub decl_name: String,
    pub kind: String,
    pub detail: String,
}

/// Records the separate audit result for an executable driver outside all
/// target theorem closures (e.g. `SpecOracle.main`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverAudit {
    pub decl_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module: String,
    pub role: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
    #[serde(default)]
    pub uses_unsafe: bool,
    #[serde(default)]
    pub uses_partial: bool,
    #[serde(default)]
    pub uses_opaque: bool,
    #[serde(default)]
    pub uses_io: bool,
    pub disqualifies_theorems: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Output of theorem-closure-scoped auditing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditResult {
    pub passed: bool,
    pub toolchain_version: String,
    pub lean_437_verified: bool,
    pub closure_decls: BTreeMap<String, Vec<String>>,
    pub all_closure_decls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_axioms: Vec<String>,
    pub permitted_axioms: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_attributes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_assumptions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ClosureFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub executable_driver_audits: Vec<DriverAudit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Personal SSHSIG authorization binding a challenge digest.
/// The signed SSHSIG message is the lowercase 64-hex `challenge_digest` string bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeAuth {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub challenge_bytes: Vec<u8>,
    #[serde(default)]
    pub signature_pem: Vec<u8>,
    pub namespace: String,
    #[serde(default)]
    pub allowed_signers_raw: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<DateTime<Utc>>,
}

/// Execution and completeness evidence for `leanchecker`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeanCheckerEvidence {
    #[serde(default)]
    pub ran: bool,
    #[serde(default)]
    pub passed: bool,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default)]
    pub complete: bool,
    pub binary_digest: String,
    pub environment_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transcript_bytes: Vec<u8>,
    pub transcript_digest: String,
}

/// `lean4export` or `comparator` verification against the signed spec.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparatorEvidence {
    pub tool: String,
    #[serde(default)]
    pub ran: bool,
    #[serde(default)]
    pub passed: bool,
    #[serde(default)]
    pub signature_matched: bool,
    pub spec_digest: String,
    pub challenge_digest: String,
    pub tool_digest: String,
    pub transcript_digest: String,
}

/// All pinned inputs for a complete R28 Lean audit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSpec {
    pub schema_version: String,
    pub project_id: String,
    pub statement_id: String,
    pub spec_digest: String,
    pub challenge_digest: String,
    pub toolchain_version: String,
    pub pinned_imports: Vec<String>,
    pub target_theorems: Vec<String>,
    pub target_digest: String,
    pub domain_digest: String,
    pub qualification_digest: String,
    pub proof_env_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proof_env_bytes: Vec<u8>,
    pub policy: LeanPolicy,
    pub challenge_auth: ChallengeAuth,
    pub lean_checker: LeanCheckerEvidence,
    pub comparator: ComparatorEvidence,
    pub graph: DeclGraph,
    pub salt: String,
    pub observable_inputs_digest: String,
    pub policy_digest: String,
    pub obligation_revision: String,
    pub run_id: String,
    pub shard_id: String,
    pub verifier_id: String,
    pub verifier_binary_digest: String,
    pub invocation_digest: String,
    pub environment_digest: String,
    pub platform: String,
    pub profile: String,
    pub purpose: String,
    pub group: String,
    pub trust_epoch: Counter,
    pub trust_domain: String,
    pub actual_isolation_tier: IsolationTier,
    pub actual_isolation_props: IsolationProperties,
}

/// Full result of [`audit`], including the emitted design [`VerifierOutcome`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub schema_version: String,
    pub passed: bool,
    pub reason_code: String,
    pub challenge_verified: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub challenge_signer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub challenge_role: String,
    pub lean_checker_passed: bool,
    pub comparator_passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_result: Option<AuditResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<VerifierOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Parsed Lean `major.minor.patch` version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Parses Lean version strings such as `"4.37.0"`, `"v4.37.0"`, or
/// `"leanprover/lean4:v4.37.0"`. Rejects pre-release suffixes and arbitrary
/// colon prefixes for pinned builds.
pub fn parse_lean_version(raw: &str) -> Result<SemVer, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("empty Lean version".to_string());
    }
    if s.contains(':') {
        let Some(rest) = s.strip_prefix("leanprover/lean4:") else {
            return Err(format!(
                "malformed Lean version {raw:?}: only \"leanprover/lean4:\" prefix is permitted"
            ));
        };
        if rest.contains(':') {
            return Err(format!(
                "malformed Lean version {raw:?}: unexpected extra ':'"
            ));
        }
        s = rest;
    }
    let s = s.strip_prefix('v').unwrap_or(s);
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 {
        return Err(format!(
            "malformed Lean version {raw:?} (expected major.minor.patch)"
        ));
    }
    let mut nums = [0u64; 3];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "malformed Lean version {raw:?}: non-numeric segment {p:?}"
            ));
        }
        nums[i] = p
            .parse::<u64>()
            .map_err(|e| format!("malformed Lean version {raw:?}: {e}"))?;
    }
    Ok(SemVer {
        major: nums[0],
        minor: nums[1],
        patch: nums[2],
    })
}

/// Checks that `raw` parses cleanly and is `>= min_version` (default `4.37.0`).
pub fn meets_min_lean_version(raw: &str, min_version: &str) -> Result<bool, String> {
    let min_v = if min_version.trim().is_empty() {
        MIN_LEAN_VERSION
    } else {
        min_version
    };
    let floor = parse_lean_version(MIN_LEAN_VERSION)?;
    let req = parse_lean_version(min_v).map_err(|e| format!("invalid minimum Lean version: {e}"))?;
    if req < floor {
        return Err(format!(
            "minimum Lean version {req} cannot be lower than {floor}"
        ));
    }
    let got = parse_lean_version(raw)?;
    Ok(got >= req)
}

/// Validates the SHA-256 challenge digest (if raw bytes are supplied) and
/// verifies the required personal human SSHSIG signature against `allowed_signers`
/// under `oath-approval-v1` or `oath-spec-v1` (R28).
pub fn verify_challenge_signature(
    challenge_digest: &str,
    auth: &ChallengeAuth,
) -> Result<SignerIdentity, OathError> {
    if !is_lower_hex_64(challenge_digest) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "challenge_digest must be a 64-hex sha256 digest",
            false,
        ));
    }
    if !auth.challenge_bytes.is_empty() {
        let actual = sha256_hex(&auth.challenge_bytes);
        if actual != challenge_digest {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_SPEC_MISMATCH,
                format!(
                    "challenge bytes sha256 {actual} does not match pinned challenge_digest {challenge_digest}"
                ),
                false,
            ));
        }
    }
    if !is_allowed_challenge_namespace(&auth.namespace) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!(
                "invalid challenge SSHSIG namespace {:?} (expected oath-approval-v1 or oath-spec-v1)",
                auth.namespace
            ),
            false,
        ));
    }
    if auth.signature_pem.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "missing required personal SSHSIG challenge signature",
            false,
        ));
    }
    if auth.allowed_signers_raw.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "missing allowed_signers for challenge verification",
            false,
        ));
    }
    let signers = parse_allowed_signers(&auth.allowed_signers_raw).map_err(|e| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("invalid allowed_signers: {e}"),
            false,
        )
    })?;
    let now = auth.now.unwrap_or_else(Utc::now);

    // Global key revocation pass: any key revoked on any line is unconditionally rejected.
    let revoked_keys: BTreeSet<String> = signers
        .iter()
        .filter(|s| s.revoked)
        .map(|s| s.key_id.clone())
        .collect();

    let msg = challenge_digest.as_bytes();
    let mut saw_revoked = false;
    let mut saw_role_err = false;
    let mut saw_namespace_err = false;
    let mut saw_expired = false;
    let mut saw_principal_mismatch = false;

    for s in &signers {
        let Ok((pub_key, key_id)) = parse_openssh_public_key(&s.public_key) else {
            continue;
        };
        if verify_sshsig(&auth.signature_pem, &pub_key, &auth.namespace, msg).is_err() {
            continue;
        }
        if s.revoked || revoked_keys.contains(&key_id) || revoked_keys.contains(&s.key_id) {
            saw_revoked = true;
            continue;
        }
        if !s.namespaces.is_empty() && !s.namespaces.iter().any(|ns| ns == &auth.namespace) {
            saw_namespace_err = true;
            continue;
        }
        if let Some(after) = s.valid_after
            && now < after
        {
            saw_expired = true;
            continue;
        }
        if let Some(before) = s.valid_before
            && now >= before
        {
            saw_expired = true;
            continue;
        }
        if !is_allowed_human_role(&s.role) {
            saw_role_err = true;
            continue;
        }
        if !auth.expected_principal.is_empty() && s.principal != auth.expected_principal {
            saw_principal_mismatch = true;
            continue;
        }
        let mut matched = s.clone();
        matched.key_id = key_id;
        return Ok(matched);
    }

    let message = if saw_revoked {
        "challenge signature matches a revoked key".to_string()
    } else if saw_namespace_err {
        format!(
            "challenge signer not authorized for namespace {:?}",
            auth.namespace
        )
    } else if saw_expired {
        "challenge signer key is outside its validity window".to_string()
    } else if saw_role_err {
        "challenge signer role is not an authorized personal human role".to_string()
    } else if saw_principal_mismatch {
        "challenge signer principal does not match expected principal".to_string()
    } else {
        "no valid personal SSHSIG signature matched challenge_digest".to_string()
    };
    Err(OathError::gate(
        GateStatus::PolicyViolation,
        REASON_INVALID_SIGNATURE_OR_SCHEMA,
        message,
        false,
    ))
}

/// Computes the exact transitive dependency closure starting from each target
/// theorem (and signed spec declaration) and audits transitive axioms, generated
/// declarations, and compiler attributes strictly over those closures.
pub fn audit_theorem_closures(
    graph: &DeclGraph,
    targets: &[String],
    policy: &LeanPolicy,
) -> Result<AuditResult, OathError> {
    if targets.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "at least one target theorem is required",
            false,
        ));
    }

    let default_axioms = default_permitted_axioms();
    let permitted_list = if policy.permitted_axioms.is_empty() {
        default_axioms.as_slice()
    } else {
        policy.permitted_axioms.as_slice()
    };
    let mut permitted_axioms = BTreeSet::new();
    let notes = vec![
        "Lean 4.37+ accuracy: Lean.trustCompiler was removed in Lean 4.35 and is not relied upon."
            .to_string(),
    ];
    let mut findings = Vec::new();

    for ax in permitted_list {
        let ax = ax.trim();
        if ax.is_empty() {
            continue;
        }
        if ax == AXIOM_SORRY {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_HARD_FLOOR_VIOLATION,
                "sorryAx cannot be permitted by policy",
                false,
            ));
        }
        if ax == REMOVED_AXIOM_TRUST_COMPILER {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "Lean.trustCompiler was removed in Lean 4.35 and cannot be configured as a permitted axiom",
                false,
            ));
        }
        permitted_axioms.insert(ax.to_string());
    }

    let mut permitted_attrs = BTreeSet::new();
    for a in &policy.permitted_attributes {
        let parsed = parse_attr_list(a).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid permitted attribute {a:?}: {e}"),
                false,
            )
        })?;
        for norm in parsed {
            permitted_attrs.insert(norm);
        }
    }
    let permitted_tactics: BTreeSet<String> = policy
        .permitted_tactic_assumptions
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();

    // Collect mandatory closure roots: caller-supplied targets plus ALL signed
    // spec declarations (`is_spec_decl == true`) sorted deterministically (R28).
    let mut seen_roots = BTreeSet::new();
    let mut roots = Vec::with_capacity(targets.len());
    for raw_target in targets {
        let target = raw_target.trim();
        if target.is_empty() {
            roots.push(raw_target.clone());
            continue;
        }
        if seen_roots.insert(target.to_string()) {
            roots.push(target.to_string());
        }
    }
    let mut spec_decl_roots: Vec<String> = graph
        .decls
        .iter()
        .filter(|(_, node)| node.is_spec_decl)
        .map(|(name, _)| name.trim().to_string())
        .filter(|n| !n.is_empty() && !seen_roots.contains(n))
        .collect();
    spec_decl_roots.sort();
    for sr in spec_decl_roots {
        if seen_roots.insert(sr.clone()) {
            roots.push(sr);
        }
    }

    let min_ver = if policy.min_toolchain_version.trim().is_empty() {
        MIN_LEAN_VERSION
    } else {
        policy.min_toolchain_version.trim()
    };
    let ver_res = meets_min_lean_version(&graph.toolchain_version, min_ver);
    let lean_437_verified = matches!(ver_res, Ok(true));
    if !lean_437_verified {
        let detail = match ver_res {
            Err(e) => e,
            Ok(_) => format!(
                "toolchain {:?} does not meet minimum Lean {min_ver}",
                graph.toolchain_version
            ),
        };
        findings.push(ClosureFinding {
            target: roots[0].clone(),
            decl_name: String::new(),
            kind: "version_unsupported".to_string(),
            detail,
        });
    }

    let sorted_permitted: Vec<String> = permitted_axioms.iter().cloned().collect();
    let mut closure_by_target = BTreeMap::new();
    let mut union_closure = BTreeSet::new();
    let mut observed_axioms = BTreeSet::new();
    let mut observed_attrs = BTreeSet::new();
    let mut observed_assumptions = BTreeSet::new();

    for raw_target in &roots {
        let target = raw_target.trim();
        if target.is_empty() {
            findings.push(ClosureFinding {
                target: raw_target.clone(),
                decl_name: String::new(),
                kind: "missing_decl".to_string(),
                detail: "empty target theorem name".to_string(),
            });
            continue;
        }
        if !graph.decls.contains_key(target) {
            findings.push(ClosureFinding {
                target: target.to_string(),
                decl_name: target.to_string(),
                kind: "missing_decl".to_string(),
                detail: format!("target theorem {target:?} not found in declaration graph"),
            });
            continue;
        }

        // Transitive BFS strictly from target.
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(target.to_string());
        queue.push_back(target.to_string());

        while let Some(cur) = queue.pop_front() {
            union_closure.insert(cur.clone());

            let Some(node) = graph.decls.get(&cur) else {
                if cur == AXIOM_SORRY {
                    observed_axioms.insert(cur.clone());
                    findings.push(ClosureFinding {
                        target: target.to_string(),
                        decl_name: cur,
                        kind: "sorry_ax".to_string(),
                        detail: "target closure references sorryAx".to_string(),
                    });
                    continue;
                }
                if let Some(kind) = known_reduction_axiom_kind(&cur) {
                    observed_axioms.insert(cur.clone());
                    observed_assumptions.insert(cur.clone());
                    if cur == REMOVED_AXIOM_TRUST_COMPILER {
                        findings.push(ClosureFinding {
                            target: target.to_string(),
                            decl_name: cur,
                            kind: "removed_axiom_ref".to_string(),
                            detail: "reference to Lean.trustCompiler (removed in Lean 4.35)"
                                .to_string(),
                        });
                    } else if !permitted_axioms.contains(&cur) && !permitted_tactics.contains(kind)
                    {
                        findings.push(ClosureFinding {
                            target: target.to_string(),
                            decl_name: cur.clone(),
                            kind: kind.to_string(),
                            detail: format!(
                                "unapproved tactic/compiler assumption {cur:?} in target closure"
                            ),
                        });
                    }
                    continue;
                }
                if permitted_axioms.contains(&cur) {
                    observed_axioms.insert(cur);
                    continue;
                }
                findings.push(ClosureFinding {
                    target: target.to_string(),
                    decl_name: cur.clone(),
                    kind: "missing_decl".to_string(),
                    detail: format!("dependency {cur:?} missing from declaration graph"),
                });
                continue;
            };

            // 1. Axiom declarations and direct axiom references.
            let trimmed_kind = node.kind.trim();
            if trimmed_kind.eq_ignore_ascii_case("axiom") {
                observed_axioms.insert(cur.clone());
                audit_axiom(
                    target,
                    &cur,
                    &cur,
                    &permitted_axioms,
                    &permitted_tactics,
                    &mut observed_assumptions,
                    &mut findings,
                );
            }
            for ax in &node.axioms {
                let ax = ax.trim();
                if ax.is_empty() {
                    continue;
                }
                observed_axioms.insert(ax.to_string());
                audit_axiom(
                    target,
                    &cur,
                    ax,
                    &permitted_axioms,
                    &permitted_tactics,
                    &mut observed_assumptions,
                    &mut findings,
                );
            }

            // 2. Compiler attributes (@[extern], @[implemented_by], @[csimp], compound/scoped lists, etc.).
            for raw_attr in &node.attributes {
                match parse_attr_list(raw_attr) {
                    Err(attr_err) => {
                        findings.push(ClosureFinding {
                            target: target.to_string(),
                            decl_name: cur.clone(),
                            kind: "malformed_attribute".to_string(),
                            detail: format!(
                                "malformed attribute {raw_attr:?} on {cur:?} inside target closure: {attr_err}"
                            ),
                        });
                    }
                    Ok(attrs) => {
                        for norm in attrs {
                            observed_attrs.insert(norm.clone());
                            if is_restricted_attribute(&norm) && !permitted_attrs.contains(&norm) {
                                findings.push(ClosureFinding {
                                    target: target.to_string(),
                                    decl_name: cur.clone(),
                                    kind: "forbidden_attribute".to_string(),
                                    detail: format!(
                                        "restricted attribute @[{norm}] on {cur:?} inside target closure"
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            // 3. Language/compiler constructs: unsafe, partial, opaque.
            if (node.is_unsafe || trimmed_kind.eq_ignore_ascii_case("unsafe"))
                && !policy.allow_unsafe_in_closure
            {
                observed_assumptions.insert("unsafe".to_string());
                findings.push(ClosureFinding {
                    target: target.to_string(),
                    decl_name: cur.clone(),
                    kind: "unsafe_decl".to_string(),
                    detail: format!("unsafe declaration {cur:?} inside target closure"),
                });
            }
            if (node.is_partial || trimmed_kind.eq_ignore_ascii_case("partial"))
                && !policy.allow_partial_in_closure
            {
                observed_assumptions.insert("partial".to_string());
                findings.push(ClosureFinding {
                    target: target.to_string(),
                    decl_name: cur.clone(),
                    kind: "partial_decl".to_string(),
                    detail: format!("partial declaration {cur:?} inside target closure"),
                });
            }
            if (node.is_opaque || trimmed_kind.eq_ignore_ascii_case("opaque"))
                && !policy.allow_opaque_in_closure
            {
                observed_assumptions.insert("opaque".to_string());
                findings.push(ClosureFinding {
                    target: target.to_string(),
                    decl_name: cur.clone(),
                    kind: "opaque_decl".to_string(),
                    detail: format!("opaque declaration {cur:?} inside target closure"),
                });
            }

            // 4. Tactic assumptions (native_decide, bv_decide, sorry, admit, etc.).
            if node.uses_native_decide {
                observed_assumptions.insert("native_decide".to_string());
                if !permitted_tactics.contains("native_decide") {
                    findings.push(ClosureFinding {
                        target: target.to_string(),
                        decl_name: cur.clone(),
                        kind: "native_decide".to_string(),
                        detail: format!(
                            "declaration {cur:?} inside target closure relies on native_decide"
                        ),
                    });
                }
            }
            if node.uses_bv_decide {
                observed_assumptions.insert("bv_decide".to_string());
                if !permitted_tactics.contains("bv_decide") {
                    findings.push(ClosureFinding {
                        target: target.to_string(),
                        decl_name: cur.clone(),
                        kind: "bv_decide".to_string(),
                        detail: format!(
                            "declaration {cur:?} inside target closure relies on bv_decide"
                        ),
                    });
                }
            }
            for tac in &node.tactics_used {
                let norm_tac = tac.trim().to_ascii_lowercase();
                if norm_tac == "sorry" {
                    observed_assumptions.insert("sorry".to_string());
                    findings.push(ClosureFinding {
                        target: target.to_string(),
                        decl_name: cur.clone(),
                        kind: "sorry_ax".to_string(),
                        detail: format!(
                            "declaration {cur:?} inside target closure uses sorry tactic"
                        ),
                    });
                }
                if norm_tac == "admit" {
                    observed_assumptions.insert("admit".to_string());
                    findings.push(ClosureFinding {
                        target: target.to_string(),
                        decl_name: cur.clone(),
                        kind: "admit_tactic".to_string(),
                        detail: format!(
                            "declaration {cur:?} inside target closure uses admit tactic"
                        ),
                    });
                }
                if norm_tac == "native_decide" && !node.uses_native_decide {
                    observed_assumptions.insert("native_decide".to_string());
                    if !permitted_tactics.contains("native_decide") {
                        findings.push(ClosureFinding {
                            target: target.to_string(),
                            decl_name: cur.clone(),
                            kind: "native_decide".to_string(),
                            detail: format!(
                                "declaration {cur:?} inside target closure uses native_decide"
                            ),
                        });
                    }
                }
                if norm_tac == "bv_decide" && !node.uses_bv_decide {
                    observed_assumptions.insert("bv_decide".to_string());
                    if !permitted_tactics.contains("bv_decide") {
                        findings.push(ClosureFinding {
                            target: target.to_string(),
                            decl_name: cur.clone(),
                            kind: "bv_decide".to_string(),
                            detail: format!(
                                "declaration {cur:?} inside target closure uses bv_decide"
                            ),
                        });
                    }
                }
            }

            // 5. Generated compiler declarations with suspicious suffixes.
            if node.is_generated && (cur.contains("._unsafe_rec") || cur.contains("._cstage")) {
                observed_assumptions.insert("generated_unsafe_or_cstage".to_string());
                if !policy.allow_unsafe_in_closure {
                    findings.push(ClosureFinding {
                        target: target.to_string(),
                        decl_name: cur.clone(),
                        kind: "generated_unapproved".to_string(),
                        detail: format!(
                            "generated compiler declaration {cur:?} inside target closure"
                        ),
                    });
                }
            }

            for dep in &node.dependencies {
                let dep = dep.trim();
                if !dep.is_empty() && visited.insert(dep.to_string()) {
                    queue.push_back(dep.to_string());
                }
            }
        }

        closure_by_target.insert(target.to_string(), visited.into_iter().collect());
    }

    // Audit executable drivers strictly OUTSIDE target theorem closures separately.
    let mut driver_audits = Vec::new();
    for (name, node) in &graph.decls {
        if union_closure.contains(name) || !is_executable_driver(name, node) {
            continue;
        }
        let mut norm_attrs = Vec::new();
        for a in &node.attributes {
            match parse_attr_list(a) {
                Ok(parsed) => norm_attrs.extend(parsed),
                Err(_) => {
                    let t = a.trim();
                    if !t.is_empty() {
                        norm_attrs.push(t.to_string());
                    }
                }
            }
        }
        norm_attrs.sort();
        driver_audits.push(DriverAudit {
            decl_name: name.clone(),
            module: node.module.clone(),
            role: "executable_driver".to_string(),
            attributes: norm_attrs,
            uses_unsafe: node.is_unsafe,
            uses_partial: node.is_partial,
            uses_opaque: node.is_opaque,
            uses_io: node.uses_io,
            disqualifies_theorems: false,
            notes: vec![
                "outside target theorem closures; audited strictly for executable role".to_string(),
            ],
        });
    }

    Ok(AuditResult {
        passed: findings.is_empty(),
        toolchain_version: graph.toolchain_version.clone(),
        lean_437_verified,
        closure_decls: closure_by_target,
        all_closure_decls: union_closure.into_iter().collect(),
        observed_axioms: observed_axioms.into_iter().collect(),
        permitted_axioms: sorted_permitted,
        observed_attributes: observed_attrs.into_iter().collect(),
        observed_assumptions: observed_assumptions.into_iter().collect(),
        findings,
        executable_driver_audits: driver_audits,
        notes,
    })
}

/// Executes the complete R28 Lean audit: toolchain pin check, personal challenge
/// signature verification, `leanchecker` completeness, comparator signature
/// matching, theorem-closure audit, and `VerifierOutcome` emission.
pub fn audit(spec: &AuditSpec) -> (AuditReport, Option<OathError>) {
    let mut report = AuditReport {
        schema_version: SCHEMA_VERSION_AUDIT_REPORT.to_string(),
        passed: false,
        reason_code: REASON_OK.to_string(),
        challenge_verified: false,
        challenge_signer: String::new(),
        challenge_role: String::new(),
        lean_checker_passed: false,
        comparator_passed: false,
        closure_result: None,
        outcome: None,
        errors: Vec::new(),
    };

    let mut errs = Vec::new();
    let mut exec_err = NullableError::null();

    // 1. Validate required pinned fields & digests.
    if !spec.schema_version.is_empty() && spec.schema_version != SCHEMA_VERSION_AUDIT_SPEC {
        errs.push(format!("invalid schema_version {:?}", spec.schema_version));
    }
    if spec.project_id.trim().is_empty()
        || spec.statement_id.trim().is_empty()
        || spec.pinned_imports.is_empty()
        || spec.target_theorems.is_empty()
    {
        errs.push(
            "project_id, statement_id, pinned_imports, and target_theorems are required"
                .to_string(),
        );
    }
    if !is_lower_hex_64(&spec.spec_digest) || !is_lower_hex_64(&spec.challenge_digest) {
        errs.push("spec_digest and challenge_digest must be valid 64-hex sha256 digests".into());
    }
    if !is_lower_hex_64(&spec.proof_env_digest) {
        errs.push("proof_env_digest must be a valid 64-hex sha256 digest".to_string());
    }
    if !spec.proof_env_bytes.is_empty() && is_lower_hex_64(&spec.proof_env_digest) {
        let actual = sha256_hex(&spec.proof_env_bytes);
        if actual != spec.proof_env_digest {
            errs.push(format!(
                "proof_env_bytes sha256 {actual} does not match proof_env_digest {}",
                spec.proof_env_digest
            ));
        }
    }
    if spec.actual_isolation_tier < IsolationTier::Tier2
        || !spec.actual_isolation_props.verified_tier2()
    {
        errs.push(
            "actual_isolation_tier must be >= Tier2 with verified Tier2 isolation properties"
                .to_string(),
        );
    }
    if spec.salt.trim().is_empty() || spec.observable_inputs_digest.trim().is_empty() {
        errs.push("salt and observable_inputs_digest are required".to_string());
    }

    // 2. Toolchain version pin & agreement with extracted graph.
    let min_ver = if spec.policy.min_toolchain_version.trim().is_empty() {
        MIN_LEAN_VERSION
    } else {
        spec.policy.min_toolchain_version.trim()
    };
    match meets_min_lean_version(&spec.toolchain_version, min_ver) {
        Ok(true) => {}
        Ok(false) => errs.push(format!(
            "pinned toolchain {:?} does not meet minimum Lean {min_ver}",
            spec.toolchain_version
        )),
        Err(e) => errs.push(e),
    }
    if spec.graph.toolchain_version != spec.toolchain_version {
        errs.push(format!(
            "graph toolchain_version {:?} does not match pinned toolchain {:?}",
            spec.graph.toolchain_version, spec.toolchain_version
        ));
    }

    // 3. Challenge digest + required personal human SSHSIG verification.
    match verify_challenge_signature(&spec.challenge_digest, &spec.challenge_auth) {
        Ok(signer) => {
            report.challenge_verified = true;
            report.challenge_signer = signer.principal;
            report.challenge_role = signer.role;
        }
        Err(e) => errs.push(format!("challenge authorization failed: {e}")),
    }

    // 4. leanchecker replay verification.
    let lc = &spec.lean_checker;
    let mut lc_ok = lc.ran
        && lc.passed
        && lc.exit_code == 0
        && lc.complete
        && is_lower_hex_64(&lc.binary_digest)
        && is_lower_hex_64(&lc.environment_digest)
        && is_lower_hex_64(&lc.transcript_digest);
    if lc_ok
        && !lc.transcript_bytes.is_empty()
        && sha256_hex(&lc.transcript_bytes) != lc.transcript_digest
    {
        lc_ok = false;
        errs.push("leanchecker transcript bytes do not match transcript_digest".to_string());
    }
    if !lc_ok {
        if !lc.ran || !lc.complete {
            exec_err = NullableError::some("leanchecker_incomplete");
            errs.push("leanchecker replay incomplete or not run".to_string());
        } else {
            exec_err = NullableError::some("leanchecker_failed");
            errs.push(format!(
                "leanchecker replay failed (exit={}, passed={})",
                lc.exit_code, lc.passed
            ));
        }
    }
    report.lean_checker_passed = lc_ok;

    // 5. lean4export / comparator signature match against signed spec & challenge.
    let cmp = &spec.comparator;
    let cmp_ok = is_allowed_comparator_tool(&cmp.tool)
        && cmp.ran
        && cmp.passed
        && cmp.signature_matched
        && cmp.spec_digest == spec.spec_digest
        && cmp.challenge_digest == spec.challenge_digest
        && is_lower_hex_64(&cmp.tool_digest)
        && is_lower_hex_64(&cmp.transcript_digest);
    if !cmp_ok {
        errs.push(format!(
            "comparator check failed (tool={:?}, ran={}, passed={}, sig_matched={})",
            cmp.tool, cmp.ran, cmp.passed, cmp.signature_matched
        ));
    }
    report.comparator_passed = cmp_ok;

    // 6. Theorem-closure-scoped dependency & attribute audit.
    let closure_res = match audit_theorem_closures(&spec.graph, &spec.target_theorems, &spec.policy)
    {
        Ok(res) => {
            if !res.passed {
                for f in &res.findings {
                    errs.push(format!(
                        "closure finding [{}] {}: {}",
                        f.kind, f.decl_name, f.detail
                    ));
                }
            }
            let passed = res.passed;
            report.closure_result = Some(res);
            passed
        }
        Err(e) => {
            errs.push(format!("closure audit error: {e}"));
            false
        }
    };

    let mut all_passed = errs.is_empty()
        && report.challenge_verified
        && report.lean_checker_passed
        && report.comparator_passed
        && closure_res;

    let mut replay_status = "unreplayed";
    let mut domain_verdict = DomainVerdict::Fail;
    let mut reason_code = REASON_POLICY_VIOLATION;
    if all_passed {
        replay_status = "replayed";
        domain_verdict = DomainVerdict::Pass;
        reason_code = REASON_OK;
    } else if !lc_ok && (!lc.ran || !lc.complete) {
        domain_verdict = DomainVerdict::Unknown;
        reason_code = REASON_INCOMPLETE_EXECUTION;
    } else if !report.challenge_verified {
        reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA;
    }

    let manifest_digest = match compute_spec_manifest_digest(spec) {
        Ok(d) => d,
        Err(e) => {
            report.passed = false;
            report.reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA.to_string();
            report.errors = vec![e.to_string()];
            return (report, Some(e));
        }
    };

    let (transitive_deps, obs_axioms, perm_axioms, obs_assumptions) =
        if let Some(ref cr) = report.closure_result {
            (
                cr.all_closure_decls.clone(),
                cr.observed_axioms.clone(),
                cr.permitted_axioms.clone(),
                cr.observed_assumptions.clone(),
            )
        } else {
            (
                Vec::new(),
                Vec::new(),
                default_permitted_axioms(),
                Vec::new(),
            )
        };

    let checker_id = if cmp.tool.is_empty() {
        "lean4export"
    } else {
        cmp.tool.as_str()
    };
    let checker_digest = if cmp.tool_digest.is_empty() {
        &lc.binary_digest
    } else {
        &cmp.tool_digest
    };
    let dep_digest = if is_lower_hex_64(&spec.proof_env_digest) {
        spec.proof_env_digest.clone()
    } else {
        manifest_digest.clone()
    };

    let mut outcome = VerifierOutcome {
        schema_version: SCHEMA_VERSION_VERIFIER_OUTCOME.to_string(),
        project_id: spec.project_id.clone(),
        subject_kind: oath_core::SubjectKind::Design,
        manifest_digest,
        purpose: default_str(&spec.purpose, "lean_design_proof").to_string(),
        group: default_str(&spec.group, "formal").to_string(),
        obligation_revision: default_str(&spec.obligation_revision, "v1").to_string(),
        dependency_manifest_digest: dep_digest,
        policy_digest: spec.policy_digest.clone(),
        spec_identity: spec.spec_digest.clone(),
        trust_epoch: spec.trust_epoch,
        salt: spec.salt.clone(),
        observable_inputs_digest: spec.observable_inputs_digest.clone(),
        run_id: spec.run_id.clone(),
        shard_id: default_str(&spec.shard_id, "0").to_string(),
        verifier_id: default_str(&spec.verifier_id, "oath-lean-auditor").to_string(),
        verifier_binary_digest: default_str(&spec.verifier_binary_digest, &lc.binary_digest)
            .to_string(),
        checker_id: checker_id.to_string(),
        checker_digest: checker_digest.clone(),
        invocation_digest: spec.invocation_digest.clone(),
        environment_digest: default_str(&spec.environment_digest, &lc.environment_digest)
            .to_string(),
        platform: spec.platform.clone(),
        profile: default_str(&spec.profile, "formal-design").to_string(),
        actual_isolation_tier: spec.actual_isolation_tier,
        actual_isolation_props: spec.actual_isolation_props.clone(),
        trust_domain: default_str(&spec.trust_domain, "verifier").to_string(),
        evidence_kind: EVIDENCE_KIND_LEAN_PROOF.to_string(),
        coverage_mode: "enumerated".to_string(),
        toolchain_constraint: format!("lean>={min_ver}"),
        proof_format: "lean4".to_string(),
        oracle_independence: "proof_replay".to_string(),
        independent_observer: true,
        complete: lc.complete && cmp.ran,
        bounds: Counter(transitive_deps.len() as u64),
        seed: String::new(),
        replay_status: replay_status.to_string(),
        observed_assumptions: non_empty_opt(obs_assumptions),
        permitted_assumptions: non_empty_opt(spec.policy.permitted_tactic_assumptions.clone()),
        observed_axioms: non_empty_opt(obs_axioms),
        permitted_axioms: non_empty_opt(perm_axioms),
        domain_verdict,
        execution_error: exec_err,
        design: Some(DesignOutcomePayload {
            statement_id: spec.statement_id.clone(),
            target_digest: default_str(&spec.target_digest, &spec.challenge_digest).to_string(),
            domain_digest: default_str(&spec.domain_digest, &spec.spec_digest).to_string(),
            transitive_deps: Some(transitive_deps),
            qualification_digest: default_str(&spec.qualification_digest, &spec.challenge_digest)
                .to_string(),
            proof_or_model_digest: spec.proof_env_digest.clone(),
            observed_solver_verdict: String::new(),
        }),
        implementation: None,
    };

    // Self-validate emitted VerifierOutcome before claiming passed/replayed (P1-09).
    if all_passed {
        match serde_json::to_vec(&outcome) {
            Err(e) => {
                all_passed = false;
                reason_code = REASON_INVALID_SIGNATURE_OR_SCHEMA;
                errs.push(format!("marshal verifier outcome: {e}"));
            }
            Ok(raw) => {
                if let Err(e) =
                    validate_verifier_outcome(&raw, &spec.salt, &spec.observable_inputs_digest)
                {
                    all_passed = false;
                    reason_code = match e {
                        OathError::Gate {
                            reason_code: rc, ..
                        } => rc,
                        _ => REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    };
                    errs.push(format!("emitted verifier outcome failed validation: {e}"));
                }
            }
        }
        if !all_passed {
            outcome.replay_status = "unreplayed".to_string();
            outcome.domain_verdict = DomainVerdict::Fail;
        }
    }

    report.passed = all_passed;
    report.reason_code = reason_code.to_string();
    report.errors = errs.clone();
    report.outcome = Some(outcome);

    if !all_passed {
        let err = OathError::gate(status_for_reason(reason_code), reason_code, errs.join("; "), false);
        return (report, Some(err));
    }
    (report, None)
}

fn audit_axiom(
    target: &str,
    decl_name: &str,
    ax: &str,
    permitted_axioms: &BTreeSet<String>,
    permitted_tactics: &BTreeSet<String>,
    observed_assumptions: &mut BTreeSet<String>,
    findings: &mut Vec<ClosureFinding>,
) {
    if ax == AXIOM_SORRY {
        findings.push(ClosureFinding {
            target: target.to_string(),
            decl_name: decl_name.to_string(),
            kind: "sorry_ax".to_string(),
            detail: format!("declaration {decl_name:?} depends on sorryAx"),
        });
        return;
    }
    if ax == REMOVED_AXIOM_TRUST_COMPILER {
        observed_assumptions.insert(ax.to_string());
        findings.push(ClosureFinding {
            target: target.to_string(),
            decl_name: decl_name.to_string(),
            kind: "removed_axiom_ref".to_string(),
            detail: format!(
                "declaration {decl_name:?} references {REMOVED_AXIOM_TRUST_COMPILER} (removed in Lean 4.35)"
            ),
        });
        return;
    }
    if let Some(kind) = known_reduction_axiom_kind(ax) {
        observed_assumptions.insert(ax.to_string());
        if !permitted_axioms.contains(ax) && !permitted_tactics.contains(kind) {
            findings.push(ClosureFinding {
                target: target.to_string(),
                decl_name: decl_name.to_string(),
                kind: kind.to_string(),
                detail: format!("declaration {decl_name:?} relies on unapproved axiom {ax:?} ({kind})"),
            });
        }
        return;
    }
    if !permitted_axioms.contains(ax) {
        findings.push(ClosureFinding {
            target: target.to_string(),
            decl_name: decl_name.to_string(),
            kind: "unapproved_axiom".to_string(),
            detail: format!("declaration {decl_name:?} depends on unapproved axiom {ax:?}"),
        });
    }
}

fn is_executable_driver(name: &str, node: &DeclNode) -> bool {
    if node.executable_role {
        return true;
    }
    if node.kind.trim().eq_ignore_ascii_case("driver") {
        return true;
    }
    name.ends_with(".main")
        && (node.uses_io || node.is_partial || node.is_unsafe || !node.attributes.is_empty())
}

/// Parses a Lean 4 attribute declaration such as `@[inline, extern "c_evil"]`,
/// `@[scoped implemented_by foo]`, or bare `csimp`. Strips leading Lean
/// visibility modifiers (`local`, `scoped`, `global`), extracts every attribute
/// head token in lowercase, and fails closed on malformed syntax.
fn parse_attr_list(raw: &str) -> Result<Vec<String>, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(after) = s.strip_prefix("@[") {
        let Some(inner) = after.strip_suffix(']') else {
            return Err("unterminated attribute list".to_string());
        };
        s = inner.trim();
        if s.is_empty() {
            return Err("empty attribute list".to_string());
        }
    } else {
        if s.starts_with('@') {
            return Err("malformed attribute prefix".to_string());
        }
        if s.contains("@[") || s.contains('[') || s.contains(']') {
            return Err("unexpected bracket syntax in attribute".to_string());
        }
    }

    let segments = split_attr_top_level_commas(s)?;
    let mut attrs = Vec::with_capacity(segments.len());
    for mut seg in segments {
        seg = seg.trim();
        if seg.is_empty() {
            return Err("empty entry in attribute list".to_string());
        }
        // Strip leading Lean visibility modifiers: local, scoped, global.
        while let Some(idx) = seg.find([' ', '\t', '\r', '\n']) {
            let first = seg[..idx].to_ascii_lowercase();
            if first != "local" && first != "scoped" && first != "global" {
                break;
            }
            seg = seg[idx + 1..].trim();
            if seg.is_empty() {
                return Err(format!(
                    "visibility modifier {first:?} without attribute name"
                ));
            }
        }
        let low = seg.to_ascii_lowercase();
        if matches!(low.as_str(), "local" | "scoped" | "global") {
            return Err(format!(
                "visibility modifier {low:?} without attribute name"
            ));
        }
        let end = seg
            .find(|c: char| {
                matches!(
                    c,
                    ' ' | '\t' | '\r' | '\n' | '(' | ')' | '[' | ']' | '"' | '=' | ','
                )
            })
            .unwrap_or(seg.len());
        let head = seg[..end].trim().to_ascii_lowercase();
        if head.is_empty() {
            return Err(format!("missing attribute name in {seg:?}"));
        }
        for c in head.chars() {
            let valid = c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || matches!(c, '_' | '.' | '\'' | '-');
            if !valid {
                return Err(format!(
                    "invalid character {c:?} in attribute name {head:?}"
                ));
            }
        }
        attrs.push(head);
    }
    Ok(attrs)
}

fn split_attr_top_level_commas(s: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut paren_depth = 0i32;
    let mut bracket_depth = 0i32;
    let mut in_string = false;
    let mut escaped = false;

    for (i, c) in s.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            if c == '\\' {
                escaped = true;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '(' => paren_depth += 1,
            ')' => {
                paren_depth -= 1;
                if paren_depth < 0 {
                    return Err("unbalanced ')' in attribute list".to_string());
                }
            }
            '[' => bracket_depth += 1,
            ']' => {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    return Err("unbalanced ']' in attribute list".to_string());
                }
            }
            ',' if paren_depth == 0 && bracket_depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if in_string {
        return Err("unterminated string literal in attribute list".to_string());
    }
    if paren_depth != 0 {
        return Err("unbalanced '(' in attribute list".to_string());
    }
    if bracket_depth != 0 {
        return Err("unbalanced '[' in attribute list".to_string());
    }
    parts.push(&s[start..]);
    Ok(parts)
}

fn compute_spec_manifest_digest(spec: &AuditSpec) -> Result<String, OathError> {
    let mut sorted_imports = spec.pinned_imports.clone();
    sorted_imports.sort();
    let mut sorted_targets = spec.target_theorems.clone();
    sorted_targets.sort();

    #[derive(Serialize)]
    struct ManifestPayload<'a> {
        project_id: &'a str,
        statement_id: &'a str,
        spec_digest: &'a str,
        challenge_digest: &'a str,
        toolchain_version: &'a str,
        pinned_imports: Vec<String>,
        target_theorems: Vec<String>,
        #[serde(skip_serializing_if = "str::is_empty")]
        proof_env_digest: &'a str,
    }

    let payload = ManifestPayload {
        project_id: &spec.project_id,
        statement_id: &spec.statement_id,
        spec_digest: &spec.spec_digest,
        challenge_digest: &spec.challenge_digest,
        toolchain_version: &spec.toolchain_version,
        pinned_imports: sorted_imports,
        target_theorems: sorted_targets,
        proof_env_digest: &spec.proof_env_digest,
    };
    let (_, digest) = canonical_json_and_sha256(&payload)?;
    Ok(digest)
}

fn status_for_reason(code: &str) -> GateStatus {
    match code {
        REASON_INCOMPLETE_EXECUTION => GateStatus::Inconclusive,
        REASON_REQUIRED_CASE_FAILED | REASON_REQUIRED_CASE_MISSING => GateStatus::Failed,
        _ => GateStatus::PolicyViolation,
    }
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn default_str<'a>(s: &'a str, fallback: &'a str) -> &'a str {
    if s.trim().is_empty() {
        fallback
    } else {
        s
    }
}

fn non_empty_opt(v: Vec<String>) -> Option<Vec<String>> {
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use oath_evidence::{generate_ed25519_keypair, sign_sshsig};

    fn signed_challenge_auth(
        challenge_digest: &str,
        principal: &str,
        role: &str,
        options: &str,
        namespace: &str,
    ) -> (Vec<u8>, Vec<u8>) {
        let (_, priv_key, pub_line) = generate_ed25519_keypair();
        let opt = if options.is_empty() {
            format!("role={role}")
        } else {
            format!("role={role},{options}")
        };
        let allowed = format!("{principal} {opt} {pub_line}\n").into_bytes();
        let sig_pem = sign_sshsig(&priv_key, namespace, challenge_digest.as_bytes()).unwrap();
        (sig_pem, allowed)
    }

    fn make_valid_audit_spec() -> AuditSpec {
        let challenge_bytes =
            b"theorem sort_preserves_multiset : forall xs, Perm (sort xs) xs".to_vec();
        let challenge_digest = sha256_hex(&challenge_bytes);
        let spec_digest = sha256_hex(b"signed-spec-v1");
        let proof_env_bytes = b"lean-proof-env-bytes-v4.37.0".to_vec();
        let proof_env_digest = sha256_hex(&proof_env_bytes);
        let transcript_bytes = b"leanchecker: OK (0 warnings, 0 errors)".to_vec();
        let transcript_digest = sha256_hex(&transcript_bytes);

        let (sig_pem, allowed) = signed_challenge_auth(
            &challenge_digest,
            "alice@example.com",
            "maintainer",
            "",
            SSHSIG_NAMESPACE_APPROVAL,
        );

        let mut decls = BTreeMap::new();
        decls.insert(
            "SpecOracle.sort_preserves_multiset".to_string(),
            DeclNode {
                name: "SpecOracle.sort_preserves_multiset".into(),
                kind: "theorem".into(),
                module: "SpecOracle".into(),
                dependencies: vec!["SpecOracle.helper_perm".into()],
                axioms: vec!["propext".into(), "Quot.sound".into()],
                ..Default::default()
            },
        );
        decls.insert(
            "SpecOracle.helper_perm".to_string(),
            DeclNode {
                name: "SpecOracle.helper_perm".into(),
                kind: "theorem".into(),
                module: "SpecOracle".into(),
                dependencies: vec!["SpecOracle.sort".into()],
                axioms: vec!["Classical.choice".into()],
                ..Default::default()
            },
        );
        decls.insert(
            "SpecOracle.sort".to_string(),
            DeclNode {
                name: "SpecOracle.sort".into(),
                kind: "def".into(),
                module: "SpecOracle".into(),
                ..Default::default()
            },
        );
        // Auxiliary executable CLI driver strictly OUTSIDE target theorem closure (R28).
        decls.insert(
            "SpecOracle.main".to_string(),
            DeclNode {
                name: "SpecOracle.main".into(),
                kind: "def".into(),
                module: "SpecOracle".into(),
                attributes: vec![r#"@[extern "c_cli_read"]"#.into()],
                is_partial: true,
                uses_io: true,
                executable_role: true,
                ..Default::default()
            },
        );

        AuditSpec {
            schema_version: SCHEMA_VERSION_AUDIT_SPEC.into(),
            project_id: "github.com/Code000-211/example".into(),
            statement_id: "thm.sort_preserves_multiset".into(),
            spec_digest: spec_digest.clone(),
            challenge_digest: challenge_digest.clone(),
            toolchain_version: "4.37.0".into(),
            pinned_imports: vec!["Init".into(), "Std.Data.List.Perm".into()],
            target_theorems: vec!["SpecOracle.sort_preserves_multiset".into()],
            target_digest: challenge_digest.clone(),
            domain_digest: sha256_hex(b"domain-v1"),
            qualification_digest: sha256_hex(b"qual-v1"),
            proof_env_digest,
            proof_env_bytes,
            policy: LeanPolicy {
                min_toolchain_version: MIN_LEAN_VERSION.into(),
                require_personal_sig: true,
                ..Default::default()
            },
            challenge_auth: ChallengeAuth {
                challenge_bytes,
                signature_pem: sig_pem,
                namespace: SSHSIG_NAMESPACE_APPROVAL.into(),
                allowed_signers_raw: allowed,
                expected_principal: String::new(),
                now: Some(Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap()),
            },
            lean_checker: LeanCheckerEvidence {
                ran: true,
                passed: true,
                exit_code: 0,
                complete: true,
                binary_digest: sha256_hex(b"leanchecker-4.37.0"),
                environment_digest: sha256_hex(b"env-4.37.0"),
                transcript_bytes,
                transcript_digest,
            },
            comparator: ComparatorEvidence {
                tool: "lean4export".into(),
                ran: true,
                passed: true,
                signature_matched: true,
                spec_digest,
                challenge_digest,
                tool_digest: sha256_hex(b"lean4export-4.37.0"),
                transcript_digest: sha256_hex(b"cmp-transcript"),
            },
            graph: DeclGraph {
                toolchain_version: "4.37.0".into(),
                decls,
            },
            salt: "salt-2027-01".into(),
            observable_inputs_digest: sha256_hex(b"obs-inputs"),
            policy_digest: sha256_hex(b"policy-v1"),
            obligation_revision: "rev-1".into(),
            run_id: "run-lean-1".into(),
            shard_id: "0".into(),
            verifier_id: "oath-lean-auditor".into(),
            verifier_binary_digest: sha256_hex(b"verifier-bin"),
            invocation_digest: sha256_hex(b"invocation-1"),
            environment_digest: sha256_hex(b"env-4.37.0"),
            platform: "linux/amd64".into(),
            profile: "formal-design".into(),
            purpose: "lean_design_proof".into(),
            group: "formal".into(),
            trust_epoch: Counter(1),
            trust_domain: "verifier".into(),
            actual_isolation_tier: IsolationTier::Tier2,
            actual_isolation_props: IsolationProperties {
                ephemeral_sandbox: true,
                read_only_inputs: true,
                private_writable_outputs: true,
                clean_home_tmp: true,
                network_denied: true,
                resource_limits_enforced: true,
                external_supervisor: true,
                held_out_controller: false,
            },
        }
    }

    #[test]
    fn audit_valid_lean_437_with_external_cli_driver() {
        let spec = make_valid_audit_spec();
        let (report, err) = audit(&spec);
        assert!(err.is_none(), "expected clean audit pass, got {err:?}");
        assert!(
            report.passed
                && report.challenge_verified
                && report.lean_checker_passed
                && report.comparator_passed
        );
        let outcome = report.outcome.expect("emitted VerifierOutcome");
        assert_eq!(outcome.subject_kind, oath_core::SubjectKind::Design);
        assert_eq!(outcome.replay_status, "replayed");
        assert_eq!(outcome.domain_verdict, DomainVerdict::Pass);
        assert!(outcome.execution_error.is_explicit_null());
        assert!(outcome.implementation.is_none());

        let closure = report.closure_result.expect("closure result");
        assert_eq!(closure.executable_driver_audits.len(), 1);
        let drv = &closure.executable_driver_audits[0];
        assert_eq!(drv.decl_name, "SpecOracle.main");
        assert!(!drv.disqualifies_theorems);
        assert!(drv.uses_partial && drv.uses_io);
        assert!(closure.notes[0].contains(REMOVED_AXIOM_TRUST_COMPILER));

        let raw = serde_json::to_vec(&outcome).unwrap();
        validate_verifier_outcome(&raw, &spec.salt, &spec.observable_inputs_digest).unwrap();
    }

    #[test]
    fn audit_theorem_closures_rejects_forbidden_constructs() {
        type GraphCase = (&'static str, fn(&mut DeclGraph), &'static str);
        let cases: Vec<GraphCase> = vec![
            (
                "custom_unapproved_axiom",
                |g| {
                    g.decls.insert(
                        "SpecOracle.helper_perm".into(),
                        DeclNode {
                            name: "SpecOracle.helper_perm".into(),
                            kind: "axiom".into(),
                            module: "SpecOracle".into(),
                            ..Default::default()
                        },
                    );
                },
                "unapproved_axiom",
            ),
            (
                "sorryAx_transitive",
                |g| {
                    g.decls
                        .get_mut("SpecOracle.helper_perm")
                        .unwrap()
                        .axioms
                        .push("sorryAx".into());
                },
                "sorry_ax",
            ),
            (
                "native_decide_flag",
                |g| {
                    g.decls
                        .get_mut("SpecOracle.helper_perm")
                        .unwrap()
                        .uses_native_decide = true;
                },
                "native_decide",
            ),
            (
                "native_decide_ofReduceBool_axiom",
                |g| {
                    g.decls
                        .get_mut("SpecOracle.helper_perm")
                        .unwrap()
                        .axioms
                        .push("Lean.ofReduceBool".into());
                },
                "native_decide",
            ),
            (
                "bv_decide_flag",
                |g| {
                    g.decls
                        .get_mut("SpecOracle.helper_perm")
                        .unwrap()
                        .uses_bv_decide = true;
                },
                "bv_decide",
            ),
            (
                "extern_attr_in_closure",
                |g| {
                    g.decls.get_mut("SpecOracle.sort").unwrap().attributes =
                        vec![r#"@[extern "c_fast_sort"]"#.into()];
                },
                "forbidden_attribute",
            ),
            (
                "implemented_by_attr_in_closure",
                |g| {
                    g.decls.get_mut("SpecOracle.sort").unwrap().attributes =
                        vec!["@[implemented_by SpecOracle.sortFast]".into()];
                },
                "forbidden_attribute",
            ),
            (
                "csimp_attr_in_closure",
                |g| {
                    g.decls.get_mut("SpecOracle.sort").unwrap().attributes =
                        vec!["@[csimp]".into()];
                },
                "forbidden_attribute",
            ),
            (
                "unsafe_in_closure",
                |g| g.decls.get_mut("SpecOracle.sort").unwrap().is_unsafe = true,
                "unsafe_decl",
            ),
            (
                "partial_in_closure",
                |g| g.decls.get_mut("SpecOracle.sort").unwrap().is_partial = true,
                "partial_decl",
            ),
            (
                "opaque_in_closure",
                |g| g.decls.get_mut("SpecOracle.sort").unwrap().is_opaque = true,
                "opaque_decl",
            ),
            (
                "removed_Lean_trustCompiler_ref",
                |g| {
                    g.decls
                        .get_mut("SpecOracle.helper_perm")
                        .unwrap()
                        .axioms
                        .push(REMOVED_AXIOM_TRUST_COMPILER.into());
                },
                "removed_axiom_ref",
            ),
            (
                "missing_dependency",
                |g| {
                    g.decls.get_mut("SpecOracle.sort").unwrap().dependencies =
                        vec!["SpecOracle.vanished".into()];
                },
                "missing_decl",
            ),
            (
                "unsupported_toolchain_4_36_9",
                |g| g.toolchain_version = "4.36.9".into(),
                "version_unsupported",
            ),
        ];

        for (name, mutate, want_kind) in cases {
            let mut spec = make_valid_audit_spec();
            mutate(&mut spec.graph);
            let res = audit_theorem_closures(&spec.graph, &spec.target_theorems, &spec.policy)
                .unwrap();
            assert!(!res.passed, "expected {name} to fail closure audit");
            assert!(
                res.findings.iter().any(|f| f.kind == want_kind),
                "{name}: expected finding kind {want_kind:?}, got {:?}",
                res.findings
            );
        }
    }

    #[test]
    fn audit_theorem_closures_rejects_sorry_or_trust_compiler_policy() {
        let spec = make_valid_audit_spec();
        let err = audit_theorem_closures(
            &spec.graph,
            &spec.target_theorems,
            &LeanPolicy {
                permitted_axioms: vec!["propext".into(), "sorryAx".into()],
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OathError::Gate {
                reason_code: REASON_HARD_FLOOR_VIOLATION,
                ..
            }
        ));

        assert!(
            audit_theorem_closures(
                &spec.graph,
                &spec.target_theorems,
                &LeanPolicy {
                    permitted_axioms: vec!["propext".into(), REMOVED_AXIOM_TRUST_COMPILER.into()],
                    ..Default::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    fn audit_rejects_challenge_auth_failures() {
        // missing_signature
        let mut spec = make_valid_audit_spec();
        spec.challenge_auth.signature_pem.clear();
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && !rep.challenge_verified);
        assert_eq!(rep.outcome.unwrap().replay_status, "unreplayed");

        // tampered_challenge_bytes
        let mut spec = make_valid_audit_spec();
        spec.challenge_auth.challenge_bytes = b"weakened statement".to_vec();
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && !rep.challenge_verified);

        // wrong_namespace
        let mut spec = make_valid_audit_spec();
        spec.challenge_auth.namespace = oath_core::SSHSIG_NAMESPACE_VERIFIER.into();
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && !rep.challenge_verified);

        // bot_role_rejected
        let mut spec = make_valid_audit_spec();
        let (sig_pem, allowed) = signed_challenge_auth(
            &spec.challenge_digest,
            "ci-bot",
            "verifier",
            "",
            SSHSIG_NAMESPACE_SPEC,
        );
        spec.challenge_auth.signature_pem = sig_pem;
        spec.challenge_auth.allowed_signers_raw = allowed;
        spec.challenge_auth.namespace = SSHSIG_NAMESPACE_SPEC.into();
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && !rep.challenge_verified);

        // revoked_key_rejected_globally
        let mut spec = make_valid_audit_spec();
        let (sig_pem, mut allowed_active) = signed_challenge_auth(
            &spec.challenge_digest,
            "alice@example.com",
            "maintainer",
            "",
            SSHSIG_NAMESPACE_APPROVAL,
        );
        let revoked_line = String::from_utf8(allowed_active.clone())
            .unwrap()
            .replace("role=maintainer", "role=maintainer,revoked");
        allowed_active.extend_from_slice(revoked_line.as_bytes());
        spec.challenge_auth.signature_pem = sig_pem;
        spec.challenge_auth.allowed_signers_raw = allowed_active;
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && !rep.challenge_verified);

        // valid_oath_spec_v1_namespace
        let mut spec = make_valid_audit_spec();
        let (sig_pem, allowed) = signed_challenge_auth(
            &spec.challenge_digest,
            "bob@example.com",
            "owner",
            r#"namespaces="oath-spec-v1""#,
            SSHSIG_NAMESPACE_SPEC,
        );
        spec.challenge_auth.signature_pem = sig_pem;
        spec.challenge_auth.allowed_signers_raw = allowed;
        spec.challenge_auth.namespace = SSHSIG_NAMESPACE_SPEC.into();
        let (rep, err) = audit(&spec);
        assert!(err.is_none() && rep.passed, "err={err:?}");
    }

    #[test]
    fn audit_rejects_incomplete_replay_or_comparator_mismatch() {
        let mut spec = make_valid_audit_spec();
        spec.lean_checker.complete = false;
        let (rep, err) = audit(&spec);
        let out = rep.outcome.unwrap();
        assert!(err.is_some() && !rep.passed && out.replay_status == "unreplayed");
        assert_eq!(out.domain_verdict, DomainVerdict::Unknown);

        let mut spec = make_valid_audit_spec();
        spec.comparator.signature_matched = false;
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && !rep.comparator_passed);
        assert_eq!(rep.outcome.unwrap().replay_status, "unreplayed");

        let mut spec = make_valid_audit_spec();
        spec.comparator.spec_digest = sha256_hex(b"other-spec");
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && !rep.comparator_passed);
    }

    #[test]
    fn audit_theorem_closures_cycles_and_lean_438() {
        let mut decls = BTreeMap::new();
        decls.insert(
            "A".into(),
            DeclNode {
                name: "A".into(),
                kind: "theorem".into(),
                dependencies: vec!["B".into()],
                ..Default::default()
            },
        );
        decls.insert(
            "B".into(),
            DeclNode {
                name: "B".into(),
                kind: "theorem".into(),
                dependencies: vec!["A".into()],
                axioms: vec!["propext".into()],
                ..Default::default()
            },
        );
        let graph = DeclGraph {
            toolchain_version: "leanprover/lean4:v4.38.1".into(),
            decls,
        };
        let res = audit_theorem_closures(&graph, &["A".into()], &LeanPolicy::default()).unwrap();
        assert!(res.passed && res.lean_437_verified);
        assert_eq!(res.all_closure_decls.len(), 2);
    }

    #[test]
    fn audit_theorem_closures_includes_is_spec_decl_roots() {
        let mut decls = BTreeMap::new();
        decls.insert(
            "Spec.clean_theorem".into(),
            DeclNode {
                name: "Spec.clean_theorem".into(),
                kind: "theorem".into(),
                axioms: vec!["propext".into()],
                ..Default::default()
            },
        );
        decls.insert(
            "Spec.signed_contract".into(),
            DeclNode {
                name: "Spec.signed_contract".into(),
                kind: "def".into(),
                is_spec_decl: true,
                dependencies: vec!["Spec.evil_helper".into()],
                ..Default::default()
            },
        );
        decls.insert(
            "Spec.evil_helper".into(),
            DeclNode {
                name: "Spec.evil_helper".into(),
                kind: "def".into(),
                axioms: vec!["sorryAx".into()],
                ..Default::default()
            },
        );
        let graph = DeclGraph {
            toolchain_version: "4.37.0".into(),
            decls,
        };
        let res = audit_theorem_closures(
            &graph,
            &["Spec.clean_theorem".into()],
            &LeanPolicy::default(),
        )
        .unwrap();
        assert!(!res.passed);
        assert!(res.closure_decls.contains_key("Spec.signed_contract"));
        assert!(
            res.findings
                .iter()
                .any(|f| f.target == "Spec.signed_contract" && f.kind == "sorry_ax")
        );
    }

    #[test]
    fn audit_theorem_closures_compound_scoped_and_malformed_attributes() {
        for attr in [
            r#"@[inline, extern "c_evil"]"#,
            "@[scoped implemented_by foo]",
            "@[local csimp]",
            "@[global local export]",
            "@[extern,inline]",
            r#"@[inline, simp "a,b", extern "c_fn"]"#,
        ] {
            let mut spec = make_valid_audit_spec();
            spec.graph.decls.get_mut("SpecOracle.sort").unwrap().attributes =
                vec![attr.to_string()];
            let res = audit_theorem_closures(&spec.graph, &spec.target_theorems, &spec.policy)
                .unwrap();
            assert!(!res.passed, "expected {attr:?} rejected");
            assert!(
                res.findings.iter().any(|f| f.kind == "forbidden_attribute"),
                "{attr:?}: {:?}",
                res.findings
            );
        }

        for attr in [
            "@[extern",
            "extern]",
            "@[inline, ]",
            "@[scoped]",
            r#"@[inline, "unterminated]"#,
        ] {
            let mut spec = make_valid_audit_spec();
            spec.graph.decls.get_mut("SpecOracle.sort").unwrap().attributes =
                vec![attr.to_string()];
            let res = audit_theorem_closures(&spec.graph, &spec.target_theorems, &spec.policy)
                .unwrap();
            assert!(!res.passed, "expected malformed {attr:?} rejected");
            assert!(
                res.findings.iter().any(|f| f.kind == "malformed_attribute"),
                "{attr:?}: {:?}",
                res.findings
            );
        }

        // Benign compound attribute list should pass.
        let mut spec = make_valid_audit_spec();
        spec.graph.decls.get_mut("SpecOracle.sort").unwrap().attributes =
            vec![r#"@[inline, local simp "a, b"]"#.into()];
        let res =
            audit_theorem_closures(&spec.graph, &spec.target_theorems, &spec.policy).unwrap();
        assert!(res.passed);
    }

    #[test]
    fn audit_p1_09_hardening() {
        let mut spec = make_valid_audit_spec();
        spec.proof_env_digest.clear();
        spec.proof_env_bytes.clear();
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && rep.outcome.unwrap().replay_status != "replayed");

        let mut spec = make_valid_audit_spec();
        spec.salt.clear();
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && rep.outcome.unwrap().replay_status != "replayed");

        let mut spec = make_valid_audit_spec();
        spec.observable_inputs_digest.clear();
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && rep.outcome.unwrap().replay_status != "replayed");

        let mut spec = make_valid_audit_spec();
        spec.actual_isolation_tier = IsolationTier::Tier1;
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && rep.outcome.unwrap().replay_status != "replayed");

        let mut spec = make_valid_audit_spec();
        spec.actual_isolation_props.network_denied = false;
        let (rep, err) = audit(&spec);
        assert!(err.is_some() && !rep.passed && rep.outcome.unwrap().replay_status != "replayed");

        for kind in [" unsafe ", "\tpartial\n", " opaque "] {
            let mut spec = make_valid_audit_spec();
            spec.graph.decls.get_mut("SpecOracle.sort").unwrap().kind = kind.into();
            let res = audit_theorem_closures(&spec.graph, &spec.target_theorems, &spec.policy)
                .unwrap();
            assert!(!res.passed, "expected kind {kind:?} failed closed");
        }

        for tac in ["sorry", "admit", " SORRY "] {
            let mut spec = make_valid_audit_spec();
            spec.graph
                .decls
                .get_mut("SpecOracle.helper_perm")
                .unwrap()
                .tactics_used = vec![tac.into()];
            spec.policy.permitted_tactic_assumptions = vec!["sorry".into(), "admit".into()];
            let res = audit_theorem_closures(&spec.graph, &spec.target_theorems, &spec.policy)
                .unwrap();
            assert!(!res.passed, "expected tactic {tac:?} unconditionally rejected");
        }

        for bad in [
            "4.36.0:4.37.0",
            "foo:v4.37.0",
            "leanprover/lean4:4.36.0:4.37.0",
            "vv4.37.0",
        ] {
            assert!(parse_lean_version(bad).is_err(), "bad version {bad:?}");
        }
        for good in [
            "4.37.0",
            "v4.37.0",
            "leanprover/lean4:v4.37.0",
            "leanprover/lean4:4.37.0",
        ] {
            assert_eq!(parse_lean_version(good).unwrap().to_string(), "4.37.0");
        }
    }
}
