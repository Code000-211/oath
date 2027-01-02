//! Deterministic SMT-LIB 2.7 roundtrip query generator with explicit implication
//! premises, let-expansion, Boolean constant folding, and non-tautology queries (R16),
//! matching `internal/spec/roundtrip.go`.

use crate::jcs::{canonical_json_and_sha256, sha256_hex};
use crate::types::{
    GateStatus, OathError, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_POLICY_VIOLATION,
    REASON_REQUIRED_CASE_MISSING,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Identifies the deterministic SMT-LIB query generator.
pub const ROUNDTRIP_GENERATOR_VERSION: &str = "oath.roundtrip-gen/v1";

const MAX_SMT_NORM_DEPTH: usize = 32;
const MAX_SMT_NORM_BUDGET: usize = 8192;

/// Maps a typed formal clause to a reviewed statement.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatementMapping {
    #[serde(default)]
    pub statement_id: String,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub formula_term: String,
    #[serde(default)]
    pub kind: String, // "premise" | "guarantee" | "invariant" | "assumption"
}

fn is_allowed_mapping_kind(k: &str) -> bool {
    matches!(k, "premise" | "guarantee" | "invariant" | "assumption")
}

fn is_allowed_recon_context(k: &str) -> bool {
    matches!(
        k,
        "shared_signature"
            | "domain"
            | "blind_backtranslation"
            | "public_definitions"
            | "typed_glossary"
    )
}

fn is_forbidden_formula_command(head: &str) -> bool {
    matches!(
        head,
        "check-sat"
            | "check-sat-assuming"
            | "exit"
            | "reset"
            | "reset-assertions"
            | "set-option"
            | "set-info"
            | "set-logic"
            | "get-model"
            | "get-value"
            | "get-assertions"
            | "get-assignment"
            | "get-proof"
            | "get-unsat-assumptions"
            | "get-unsat-core"
            | "get-info"
            | "get-option"
            | "echo"
            | "assert"
            | "push"
            | "pop"
            | "include"
            | "simplify"
            | "eval"
    ) || head.starts_with("declare-")
        || head.starts_with("define-")
}

fn is_allowed_shared_sig_head(head: &str) -> bool {
    matches!(
        head,
        "declare-const" | "declare-fun" | "declare-sort" | "declare-datatype" | "declare-datatypes"
    )
}

fn is_allowed_domain_head(head: &str) -> bool {
    is_allowed_shared_sig_head(head) || matches!(head, "define-sort" | "assert")
}

fn is_smt_builtin_symbol(sym: &str) -> bool {
    matches!(
        sym,
        "true"
            | "false"
            | "not"
            | "and"
            | "or"
            | "xor"
            | "=>"
            | "="
            | "distinct"
            | "ite"
            | "forall"
            | "exists"
            | "let"
            | "!"
            | "+"
            | "-"
            | "*"
            | "/"
            | "div"
            | "mod"
            | "abs"
            | "<"
            | "<="
            | ">"
            | ">="
            | "Int"
            | "Bool"
            | "Real"
    )
}

/// Retained artifacts required for deterministic R16 roundtrip synthesis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundtripInput {
    #[serde(default)]
    pub leaf_id: String,
    #[serde(default)]
    pub shared_signature: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub original_formula_bytes: Vec<u8>,
    #[serde(default)]
    pub blind_backtranslation: String,
    #[serde(default)]
    pub reconstructed_formula_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub premise_formula_bytes: Vec<u8>,
    #[serde(default)]
    pub premise_free_rule: bool,
    #[serde(default)]
    pub statement_mappings: Vec<StatementMapping>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_statement_ids: Vec<String>,
    #[serde(default)]
    pub original_excluded_from_reconstruction: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconstruction_context_included: Vec<String>,
    // Legacy bare-claim fields — explicitly refused when supporting artifacts are missing:
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comparison_hash: String,
    #[serde(default)]
    pub reported_pass: bool,
}

/// Deterministically generated SMT-LIB equivalence, premise-SAT, and premise non-tautology queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundtripQueries {
    pub generator_version: String,
    pub leaf_id: String,
    pub equivalence_query_type: String,
    pub equivalence_expected: String,
    pub equivalence_query: String,
    pub equivalence_query_sha256: String,
    pub premise_sat_query_type: String,
    pub premise_sat_expected: String,
    pub premise_sat_query: String,
    pub premise_sat_query_sha256: String,
    pub premise_non_tautology_query_type: String,
    pub premise_non_tautology_expected: String,
    pub premise_non_tautology_query: String,
    pub premise_non_tautology_query_sha256: String,
    pub original_formula_sha256: String,
    pub reconstructed_formula_sha256: String,
    pub input_digest: String,
    pub used_translation_llm: bool,
}

#[derive(Debug, Clone)]
enum SmtExpr {
    Atom { is_str: bool, text: String },
    List(Vec<SmtExpr>),
}

impl SmtExpr {
    fn atom(text: impl Into<String>) -> Self {
        SmtExpr::Atom {
            is_str: false,
            text: text.into(),
        }
    }

    fn as_symbol(&self) -> Option<&str> {
        match self {
            SmtExpr::Atom { is_str: false, text } => Some(text.as_str()),
            _ => None,
        }
    }

    fn as_list(&self) -> Option<&[SmtExpr]> {
        match self {
            SmtExpr::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

/// Deterministically synthesizes SMT-LIB equivalence (`(not (= orig recon))` -> UNSAT),
/// premise-SAT (`-> SAT`), and premise non-tautology (`(not premise)` -> SAT) queries
/// without invoking any translation LLM (R16).
pub fn generate_roundtrip_queries(input: &RoundtripInput) -> Result<RoundtripQueries, OathError> {
    if input.leaf_id.trim().is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "roundtrip requires non-empty leaf_id",
            false,
        ));
    }

    // Refuse bare backtranslation + comparison hash + pass flag (R16).
    if input.original_formula_bytes.is_empty()
        || input.reconstructed_formula_bytes.is_empty()
        || input.shared_signature.trim().is_empty()
        || input.domain.trim().is_empty()
        || input.blind_backtranslation.trim().is_empty()
        || input.statement_mappings.is_empty()
    {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "roundtrip refuses bare backtranslation/hash/pass flag: requires shared_signature, domain, original_formula_bytes, blind_backtranslation, reconstructed_formula_bytes, and typed statement_mappings",
            false,
        ));
    }

    // Enforce independent reconstruction isolation.
    if !input.original_excluded_from_reconstruction {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "roundtrip requires original_excluded_from_reconstruction == true for independent equivalence verification",
            false,
        ));
    }
    for ctx_item in &input.reconstruction_context_included {
        let key = ctx_item.trim().to_ascii_lowercase();
        if !is_allowed_recon_context(&key) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "prohibited context {ctx_item:?} leaked into independent formula reconstruction"
                ),
                false,
            ));
        }
    }

    let (orig_str, orig_expr) =
        validate_smt_term_expr("original_formula_bytes", &input.original_formula_bytes)?;
    let (recon_str, recon_expr) =
        validate_smt_term_expr("reconstructed_formula_bytes", &input.reconstructed_formula_bytes)?;
    let orig_norm = normalize_smt_for_soundness("original_formula_bytes", &orig_expr)?;
    let recon_norm = normalize_smt_for_soundness("reconstructed_formula_bytes", &recon_expr)?;

    let premise_str = if !input.premise_formula_bytes.is_empty() {
        let (p_str, p_expr) =
            validate_smt_term_expr("premise_formula_bytes", &input.premise_formula_bytes)?;
        let prem_norm = normalize_smt_for_soundness("premise_formula_bytes", &p_expr)?;
        if is_trivial_tautology(&prem_norm) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "premise_formula_bytes must not be a trivial tautology (e.g. true, (not false), (let ((t true)) t), or (= x x))",
                false,
            ));
        }
        if contains_implication_or_equivalent(&prem_norm) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "premise_formula_bytes must state the concrete precondition itself, not an implication or boolean implication rewrite",
                false,
            ));
        }
        if let Some(impl_prem) = extract_top_implication_premise(&orig_norm) {
            let p_syms = collect_free_symbols(&impl_prem);
            if !p_syms.is_empty() {
                let prem_syms = collect_free_symbols(&prem_norm);
                if !prem_syms.iter().any(|s| p_syms.contains(s)) {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_POLICY_VIOLATION,
                        "premise_formula_bytes shares no free symbols with the implication antecedent in original_formula_bytes",
                        false,
                    ));
                }
            }
        }
        p_str
    } else if input.premise_free_rule {
        for m in &input.statement_mappings {
            if m.kind.trim().eq_ignore_ascii_case("premise") {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    format!(
                        "premise_free_rule=true is forbidden when statement_mappings declares premise {:?}; supply explicit premise_formula_bytes",
                        m.statement_id
                    ),
                    false,
                ));
            }
        }
        if is_trivial_tautology(&orig_norm) || is_trivial_tautology(&recon_norm) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "premise_free_rule=true is forbidden on a trivial tautology",
                false,
            ));
        }
        if contains_implication_or_equivalent(&orig_norm)
            || contains_implication_or_equivalent(&recon_norm)
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "premise_free_rule=true is forbidden on an implication formula or boolean/arithmetic implication rewrite; supply explicit premise_formula_bytes to test precondition satisfiability",
                false,
            ));
        }
        orig_str.clone()
    } else {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_REQUIRED_CASE_MISSING,
            "roundtrip premise_sat requires explicit premise_formula_bytes (or premise_free_rule=true for unconditional non-implication rules)",
            false,
        ));
    };

    let sig_str = validate_shared_signature(&input.shared_signature)?;
    let (logic_stmt, dom_body) = validate_domain(&input.domain)?;

    // Validate typed statement mapping and check coverage of required statements.
    let mut seen_stmt: HashSet<&str> = HashSet::with_capacity(input.statement_mappings.len());
    let leaf_id = input.leaf_id.trim();
    for m in &input.statement_mappings {
        if m.statement_id.trim().is_empty()
            || m.node_id.trim().is_empty()
            || m.formula_term.trim().is_empty()
        {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "roundtrip statement mapping requires non-empty statement_id, node_id, and formula_term",
                false,
            ));
        }
        if m.node_id.trim() != leaf_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!(
                    "roundtrip statement mapping {:?} node_id {:?} != leaf_id {leaf_id:?}",
                    m.statement_id, m.node_id
                ),
                false,
            ));
        }
        validate_smt_term_expr(
            &format!("statement_mappings[{}].formula_term", m.statement_id),
            m.formula_term.as_bytes(),
        )?;
        if !is_allowed_mapping_kind(&m.kind) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!(
                    "roundtrip statement mapping {:?} has unknown kind {:?}",
                    m.statement_id, m.kind
                ),
                false,
            ));
        }
        if !seen_stmt.insert(m.statement_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("duplicate roundtrip statement mapping for {:?}", m.statement_id),
                false,
            ));
        }
    }
    for req_id in &input.required_statement_ids {
        if !seen_stmt.contains(req_id.as_str()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_REQUIRED_CASE_MISSING,
                format!("roundtrip missing typed mapping for required statement {req_id:?}"),
                false,
            ));
        }
    }

    let comment_leaf = sanitize_comment(&input.leaf_id);

    // Synthesize deterministic equivalence query: (not (= orig recon)) -> UNSAT.
    // Per SMT-LIB 2.7 §4.1.2/§4.2.1, (set-logic ...) strictly precedes all declare-*/define-*/assert commands.
    let mut eq_query = String::new();
    eq_query.push_str("; ");
    eq_query.push_str(ROUNDTRIP_GENERATOR_VERSION);
    eq_query.push_str(" equivalence query\n; leaf: ");
    eq_query.push_str(&comment_leaf);
    eq_query.push('\n');
    if !logic_stmt.is_empty() {
        eq_query.push_str(&logic_stmt);
        eq_query.push('\n');
    }
    eq_query.push_str(&sig_str);
    eq_query.push('\n');
    if !dom_body.is_empty() {
        eq_query.push_str(&dom_body);
        eq_query.push('\n');
    }
    eq_query.push_str("(define-fun _oath_orig () Bool\n  ");
    eq_query.push_str(&orig_str);
    eq_query.push_str("\n)\n(define-fun _oath_recon () Bool\n  ");
    eq_query.push_str(&recon_str);
    eq_query.push_str("\n)\n(assert (not (= _oath_orig _oath_recon)))\n(check-sat)\n");

    // Synthesize deterministic premise-SAT query -> SAT.
    let mut sat_query = String::new();
    sat_query.push_str("; ");
    sat_query.push_str(ROUNDTRIP_GENERATOR_VERSION);
    sat_query.push_str(" premise_sat query\n; leaf: ");
    sat_query.push_str(&comment_leaf);
    sat_query.push('\n');
    if !logic_stmt.is_empty() {
        sat_query.push_str(&logic_stmt);
        sat_query.push('\n');
    }
    sat_query.push_str(&sig_str);
    sat_query.push('\n');
    if !dom_body.is_empty() {
        sat_query.push_str(&dom_body);
        sat_query.push('\n');
    }
    sat_query.push_str("(assert\n  ");
    sat_query.push_str(&premise_str);
    sat_query.push_str("\n)\n(check-sat)\n");

    // Synthesize deterministic premise non-tautology (falsifiability) query -> SAT (R2-P0-1).
    let mut non_taut_query = String::new();
    non_taut_query.push_str("; ");
    non_taut_query.push_str(ROUNDTRIP_GENERATOR_VERSION);
    non_taut_query.push_str(" premise_non_tautology query\n; leaf: ");
    non_taut_query.push_str(&comment_leaf);
    non_taut_query.push('\n');
    if !logic_stmt.is_empty() {
        non_taut_query.push_str(&logic_stmt);
        non_taut_query.push('\n');
    }
    non_taut_query.push_str(&sig_str);
    non_taut_query.push('\n');
    if !dom_body.is_empty() {
        non_taut_query.push_str(&dom_body);
        non_taut_query.push('\n');
    }
    non_taut_query.push_str("(assert (not\n  ");
    non_taut_query.push_str(&premise_str);
    non_taut_query.push_str("\n))\n(check-sat)\n");

    let mut mappings_copy = input.statement_mappings.clone();
    mappings_copy.sort_by(|a, b| a.statement_id.cmp(&b.statement_id));
    let dom_canon = if dom_body.is_empty() {
        logic_stmt
    } else if logic_stmt.is_empty() {
        dom_body
    } else {
        format!("{logic_stmt}\n{dom_body}")
    };

    #[derive(Serialize)]
    struct DigestInput<'a> {
        generator: &'a str,
        leaf_id: &'a str,
        signature: &'a str,
        domain: &'a str,
        orig_sha: &'a str,
        recon_sha: &'a str,
        prem_sha: &'a str,
        mappings: &'a [StatementMapping],
    }
    let orig_sha = sha256_hex(&input.original_formula_bytes);
    let recon_sha = sha256_hex(&input.reconstructed_formula_bytes);
    let prem_sha = sha256_hex(premise_str.as_bytes());
    let (_, input_digest) = canonical_json_and_sha256(&DigestInput {
        generator: ROUNDTRIP_GENERATOR_VERSION,
        leaf_id: &input.leaf_id,
        signature: &sig_str,
        domain: &dom_canon,
        orig_sha: &orig_sha,
        recon_sha: &recon_sha,
        prem_sha: &prem_sha,
        mappings: &mappings_copy,
    })?;

    Ok(RoundtripQueries {
        generator_version: ROUNDTRIP_GENERATOR_VERSION.to_string(),
        leaf_id: input.leaf_id.clone(),
        equivalence_query_type: "equivalence".to_string(),
        equivalence_expected: "unsat".to_string(),
        equivalence_query_sha256: sha256_hex(eq_query.as_bytes()),
        equivalence_query: eq_query,
        premise_sat_query_type: "premise_sat".to_string(),
        premise_sat_expected: "sat".to_string(),
        premise_sat_query_sha256: sha256_hex(sat_query.as_bytes()),
        premise_sat_query: sat_query,
        premise_non_tautology_query_type: "premise_non_tautology".to_string(),
        premise_non_tautology_expected: "sat".to_string(),
        premise_non_tautology_query_sha256: sha256_hex(non_taut_query.as_bytes()),
        premise_non_tautology_query: non_taut_query,
        original_formula_sha256: orig_sha,
        reconstructed_formula_sha256: recon_sha,
        input_digest,
        used_translation_llm: false,
    })
}

fn validate_smt_term_expr(field: &str, raw: &[u8]) -> Result<(String, SmtExpr), OathError> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("{field} must be valid UTF-8"),
            false,
        )
    })?;
    let s = text.trim();
    if s.is_empty() || s.contains('\0') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("{field} must not be empty or contain NUL bytes"),
            false,
        ));
    }
    let mut exprs = parse_smt_lib_exprs(field, s)?;
    if exprs.len() != 1 {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!(
                "{field} must be exactly one SMT-LIB S-expression term, got {}",
                exprs.len()
            ),
            false,
        ));
    }
    let expr = exprs.pop().unwrap();
    if contains_empty_smt_list(&expr) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            format!("{field} must not contain empty SMT-LIB S-expression ()"),
            false,
        ));
    }
    reject_command_heads(field, &expr)?;
    Ok((s.to_string(), expr))
}

fn contains_empty_smt_list(e: &SmtExpr) -> bool {
    match e {
        SmtExpr::Atom { .. } => false,
        SmtExpr::List(items) => items.is_empty() || items.iter().any(contains_empty_smt_list),
    }
}

fn validate_shared_signature(raw: &str) -> Result<String, OathError> {
    let s = raw.trim();
    if s.is_empty() || s.contains('\0') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "shared_signature must not be empty or contain NUL bytes",
            false,
        ));
    }
    let exprs = parse_smt_lib_exprs("shared_signature", s)?;
    if exprs.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "shared_signature must contain at least one declaration",
            false,
        ));
    }
    for expr in &exprs {
        let Some(items) = expr.as_list() else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "shared_signature entries must be SMT-LIB declaration lists",
                false,
            ));
        };
        if items.len() < 2 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "shared_signature entries must be SMT-LIB declaration lists",
                false,
            ));
        }
        let Some(head_raw) = items[0].as_symbol() else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "shared_signature entries must be SMT-LIB declaration lists",
                false,
            ));
        };
        let head = canonical_smt_symbol(head_raw);
        if !is_allowed_shared_sig_head(&head) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("shared_signature contains disallowed command {head:?}"),
                false,
            ));
        }
        for arg in &items[1..] {
            reject_command_heads("shared_signature", arg)?;
        }
    }
    Ok(s.to_string())
}

fn validate_domain(raw: &str) -> Result<(String, String), OathError> {
    let s = raw.trim();
    if s.is_empty() || s.contains('\0') {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "domain must not be empty or contain NUL bytes",
            false,
        ));
    }
    let exprs = parse_smt_lib_exprs("domain", s)?;
    if exprs.is_empty() {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
            "domain must contain at least one declaration, assertion, or logic identifier",
            false,
        ));
    }
    if exprs.len() == 1
        && let Some(atom) = exprs[0].as_symbol()
        && is_bare_logic_ident(atom)
    {
        return Ok((format!("(set-logic {atom})"), String::new()));
    }
    let mut logic_stmt = String::new();
    let mut body_parts = Vec::new();
    for expr in &exprs {
        let Some(items) = expr.as_list() else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "domain entries must be safe SMT-LIB declaration, set-logic, or assert commands",
                false,
            ));
        };
        if items.len() < 2 {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "domain entries must be safe SMT-LIB declaration, set-logic, or assert commands",
                false,
            ));
        }
        let Some(head_raw) = items[0].as_symbol() else {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "domain entries must be safe SMT-LIB declaration, set-logic, or assert commands",
                false,
            ));
        };
        let head = canonical_smt_symbol(head_raw);
        if head == "set-logic" {
            if !logic_stmt.is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "domain must contain at most one (set-logic ...) command",
                    false,
                ));
            }
            if items.len() != 2 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "domain (set-logic ...) must take a single valid SMT-LIB logic identifier",
                    false,
                ));
            }
            let Some(logic) = items[1].as_symbol().filter(|a| is_bare_logic_ident(a)) else {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "domain (set-logic ...) must take a single valid SMT-LIB logic identifier",
                    false,
                ));
            };
            logic_stmt = format!("(set-logic {logic})");
            continue;
        }
        if !is_allowed_domain_head(&head) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("domain contains disallowed command {head:?}"),
                false,
            ));
        }
        if head == "assert" {
            if items.len() != 2 {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "domain (assert ...) must have exactly one body term",
                    false,
                ));
            }
            if is_trivial_contradiction(&items[1]) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_POLICY_VIOLATION,
                    "domain must not assert a trivial contradiction",
                    false,
                ));
            }
        }
        for arg in &items[1..] {
            reject_command_heads("domain", arg)?;
        }
        body_parts.push(render_smt_expr(expr));
    }
    Ok((logic_stmt, body_parts.join("\n")))
}

fn render_smt_expr(e: &SmtExpr) -> String {
    match e {
        SmtExpr::Atom { text, .. } => text.clone(),
        SmtExpr::List(items) => {
            let parts: Vec<String> = items.iter().map(render_smt_expr).collect();
            format!("({})", parts.join(" "))
        }
    }
}

fn is_bare_logic_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_bool_const(e: &SmtExpr, val: &str) -> bool {
    e.as_symbol()
        .is_some_and(|s| canonical_smt_symbol(s) == val)
}

fn normalize_smt_for_soundness(field: &str, e: &SmtExpr) -> Result<SmtExpr, OathError> {
    let mut budget = MAX_SMT_NORM_BUDGET;
    let env = HashMap::new();
    expand_and_fold_smt(e, &env, 0, &mut budget).map_err(|msg| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            format!("{field} failed soundness normalization: {msg}"),
            false,
        )
    })
}

fn expand_and_fold_smt(
    e: &SmtExpr,
    env: &HashMap<String, SmtExpr>,
    depth: usize,
    budget: &mut usize,
) -> Result<SmtExpr, String> {
    if depth > MAX_SMT_NORM_DEPTH {
        return Err(format!(
            "exceeded max let/AST normalization depth ({MAX_SMT_NORM_DEPTH})"
        ));
    }
    if *budget <= 1 {
        return Err(format!(
            "exceeded max AST normalization node budget ({MAX_SMT_NORM_BUDGET})"
        ));
    }
    *budget -= 1;

    let Some(items) = e.as_list() else {
        if let Some(sym) = e.as_symbol()
            && let Some(bound) = env.get(&canonical_smt_symbol(sym))
        {
            return Ok(bound.clone());
        }
        return Ok(e.clone());
    };
    if items.is_empty() {
        return Ok(e.clone());
    }
    if let Some(head_raw) = items[0].as_symbol() {
        let head = canonical_smt_symbol(head_raw);
        match head.as_str() {
            "let" => {
                if items.len() == 3
                    && let Some(bindings) = items[1].as_list()
                {
                    let mut next_env = env.clone();
                    for b in bindings {
                        if let Some(pair) = b.as_list()
                            && pair.len() == 2
                            && let Some(var) = pair[0].as_symbol()
                        {
                            let val = expand_and_fold_smt(&pair[1], env, depth + 1, budget)?;
                            next_env.insert(canonical_smt_symbol(var), val);
                        }
                    }
                    return expand_and_fold_smt(&items[2], &next_env, depth + 1, budget);
                }
            }
            "forall" | "exists" => {
                if items.len() == 3
                    && let Some(bindings) = items[1].as_list()
                {
                    let mut next_env = env.clone();
                    for b in bindings {
                        if let Some(pair) = b.as_list()
                            && pair.len() == 2
                            && let Some(var) = pair[0].as_symbol()
                        {
                            next_env.remove(&canonical_smt_symbol(var));
                        }
                    }
                    let body = expand_and_fold_smt(&items[2], &next_env, depth + 1, budget)?;
                    return Ok(SmtExpr::List(vec![items[0].clone(), items[1].clone(), body]));
                }
            }
            "!" if items.len() >= 2 => {
                return expand_and_fold_smt(&items[1], env, depth + 1, budget);
            }
            _ => {}
        }
    }

    let mut folded = Vec::with_capacity(items.len());
    folded.push(items[0].clone());
    for item in &items[1..] {
        folded.push(expand_and_fold_smt(item, env, depth + 1, budget)?);
    }
    Ok(fold_boolean_constants(SmtExpr::List(folded)))
}

fn fold_boolean_constants(e: SmtExpr) -> SmtExpr {
    let items = match &e {
        SmtExpr::List(items) if !items.is_empty() => items,
        _ => return e,
    };
    let Some(head_raw) = items[0].as_symbol() else {
        return e;
    };
    let head = canonical_smt_symbol(head_raw);
    match head.as_str() {
        "not" if items.len() == 2 => {
            if is_bool_const(&items[1], "true") {
                return SmtExpr::atom("false");
            }
            if is_bool_const(&items[1], "false") {
                return SmtExpr::atom("true");
            }
            if is_negation_expr(&items[1]) {
                return items[1].as_list().unwrap()[1].clone();
            }
        }
        "and" if items.len() >= 2 => {
            let mut kept = vec![items[0].clone()];
            for arg in &items[1..] {
                if is_bool_const(arg, "false") {
                    return SmtExpr::atom("false");
                }
                if is_bool_const(arg, "true") {
                    continue;
                }
                kept.push(arg.clone());
            }
            if kept.len() == 1 {
                return SmtExpr::atom("true");
            }
            if kept.len() == 2 {
                return kept.pop().unwrap();
            }
            return SmtExpr::List(kept);
        }
        "or" if items.len() >= 2 => {
            let mut kept = vec![items[0].clone()];
            for arg in &items[1..] {
                if is_bool_const(arg, "true") {
                    return SmtExpr::atom("true");
                }
                if is_bool_const(arg, "false") {
                    continue;
                }
                kept.push(arg.clone());
            }
            if kept.len() == 1 {
                return SmtExpr::atom("false");
            }
            if kept.len() == 2 {
                return kept.pop().unwrap();
            }
            return SmtExpr::List(kept);
        }
        "=" if items.len() == 3 => {
            if render_smt_expr(&items[1]) == render_smt_expr(&items[2]) {
                return SmtExpr::atom("true");
            }
            if (is_bool_const(&items[1], "true") && is_bool_const(&items[2], "false"))
                || (is_bool_const(&items[1], "false") && is_bool_const(&items[2], "true"))
            {
                return SmtExpr::atom("false");
            }
            if is_bool_const(&items[1], "true") {
                return items[2].clone();
            }
            if is_bool_const(&items[2], "true") {
                return items[1].clone();
            }
        }
        "distinct" | "xor" if items.len() == 3 => {
            if render_smt_expr(&items[1]) == render_smt_expr(&items[2]) {
                return SmtExpr::atom("false");
            }
            if (is_bool_const(&items[1], "true") && is_bool_const(&items[2], "false"))
                || (is_bool_const(&items[1], "false") && is_bool_const(&items[2], "true"))
            {
                return SmtExpr::atom("true");
            }
            if is_bool_const(&items[1], "false") {
                return items[2].clone();
            }
            if is_bool_const(&items[2], "false") {
                return items[1].clone();
            }
        }
        "ite" if items.len() == 4 => {
            if is_bool_const(&items[1], "true") {
                return items[2].clone();
            }
            if is_bool_const(&items[1], "false") {
                return items[3].clone();
            }
            if render_smt_expr(&items[2]) == render_smt_expr(&items[3]) {
                return items[2].clone();
            }
        }
        _ => {}
    }
    e
}

fn is_bool_negated_atom(e: &SmtExpr) -> bool {
    if is_negation_expr(e) {
        return true;
    }
    let Some(items) = e.as_list() else {
        return false;
    };
    if items.len() != 3 {
        return false;
    }
    let Some(head_raw) = items[0].as_symbol() else {
        return false;
    };
    match canonical_smt_symbol(head_raw).as_str() {
        "=" => is_bool_const(&items[1], "false") || is_bool_const(&items[2], "false"),
        "distinct" | "xor" => is_bool_const(&items[1], "true") || is_bool_const(&items[2], "true"),
        _ => false,
    }
}

fn are_complementary_disjuncts(a: &SmtExpr, b: &SmtExpr) -> bool {
    if is_negation_expr(a)
        && render_smt_expr(&a.as_list().unwrap()[1]) == render_smt_expr(b)
    {
        return true;
    }
    if is_negation_expr(b)
        && render_smt_expr(&b.as_list().unwrap()[1]) == render_smt_expr(a)
    {
        return true;
    }
    let (Some(la), Some(lb)) = (a.as_list(), b.as_list()) else {
        return false;
    };
    if la.len() != 3 || lb.len() != 3 {
        return false;
    }
    let (Some(ha_raw), Some(hb_raw)) = (la[0].as_symbol(), lb[0].as_symbol()) else {
        return false;
    };
    let ha = canonical_smt_symbol(ha_raw);
    let mut hb = canonical_smt_symbol(hb_raw);
    let (a1, a2) = (render_smt_expr(&la[1]), render_smt_expr(&la[2]));
    let (b1, b2) = (render_smt_expr(&lb[1]), render_smt_expr(&lb[2]));
    let same_order = a1 == b1 && a2 == b2;
    let swapped_order = a1 == b2 && a2 == b1;
    if !same_order && !swapped_order {
        return false;
    }
    if swapped_order {
        hb = match hb.as_str() {
            "<" => ">".to_string(),
            "<=" => ">=".to_string(),
            ">" => "<".to_string(),
            ">=" => "<=".to_string(),
            _ => hb,
        };
    }
    matches!(
        (ha.as_str(), hb.as_str()),
        ("<=", ">=")
            | (">=", "<=")
            | ("<", ">=")
            | (">=", "<")
            | ("<=", ">")
            | (">", "<=")
            | ("=", "distinct")
            | ("distinct", "=")
    )
}

fn contains_implication_or_equivalent(e: &SmtExpr) -> bool {
    let Some(items) = e.as_list() else {
        return false;
    };
    if items.is_empty() {
        return false;
    }
    if let Some(head_raw) = items[0].as_symbol() {
        let head = canonical_smt_symbol(head_raw);
        match head.as_str() {
            "=>" => return true,
            "or" if items.len() >= 3 => {
                for (i, arg) in items[1..].iter().enumerate() {
                    if is_bool_negated_atom(arg) {
                        return true;
                    }
                    for other in &items[1 + i + 1..] {
                        if are_complementary_disjuncts(arg, other) {
                            return true;
                        }
                    }
                }
            }
            "ite"
                if items.len() == 4
                    && (is_bool_const(&items[2], "true") || is_bool_const(&items[3], "true")) =>
            {
                return true;
            }
            "not"
                if items.len() == 2
                    && is_list_with_head(&items[1], "and")
                    && items[1].as_list().unwrap().len() >= 3 =>
            {
                if items[1].as_list().unwrap()[1..]
                    .iter()
                    .any(is_bool_negated_atom)
                {
                    return true;
                }
            }
            "=" if items.len() == 3
                && (is_absorption_implication(&items[1], &items[2])
                    || is_absorption_implication(&items[2], &items[1])) =>
            {
                return true;
            }
            "xor"
                if items.len() == 3
                    && ((is_bool_const(&items[1], "true") && is_list_with_head(&items[2], "and"))
                        || (is_bool_const(&items[2], "true")
                            && is_list_with_head(&items[1], "and"))) =>
            {
                return true;
            }
            _ => {}
        }
    }
    items.iter().any(contains_implication_or_equivalent)
}

fn is_absorption_implication(compound: &SmtExpr, single: &SmtExpr) -> bool {
    if !is_list_with_head(compound, "and") && !is_list_with_head(compound, "or") {
        return false;
    }
    let items = compound.as_list().unwrap();
    if items.len() < 3 {
        return false;
    }
    let target = render_smt_expr(single);
    items[1..].iter().any(|arg| render_smt_expr(arg) == target)
}

fn extract_top_implication_premise(e: &SmtExpr) -> Option<SmtExpr> {
    let items = e.as_list()?;
    let head = canonical_smt_symbol(items.first()?.as_symbol()?);
    match head.as_str() {
        "=>" if items.len() >= 3 => {
            if items.len() == 3 {
                Some(items[1].clone())
            } else {
                let mut conj = Vec::with_capacity(items.len() - 1);
                conj.push(SmtExpr::atom("and"));
                conj.extend(items[1..items.len() - 1].iter().cloned());
                Some(SmtExpr::List(conj))
            }
        }
        "forall" | "exists" if items.len() == 3 => extract_top_implication_premise(&items[2]),
        _ => None,
    }
}

fn collect_free_symbols(e: &SmtExpr) -> HashSet<String> {
    fn walk(node: &SmtExpr, bound: &HashSet<String>, out: &mut HashSet<String>) {
        match node {
            SmtExpr::Atom { is_str: true, .. } => {}
            SmtExpr::Atom {
                is_str: false,
                text,
            } => {
                let sym = canonical_smt_symbol(text);
                if sym.is_empty() || is_smt_builtin_symbol(&sym) || bound.contains(&sym) {
                    return;
                }
                if sym.as_bytes()[0].is_ascii_digit() {
                    return;
                }
                out.insert(sym);
            }
            SmtExpr::List(items) => {
                if items.is_empty() {
                    return;
                }
                let mut start = 0;
                if let Some(head_raw) = items[0].as_symbol() {
                    let head = canonical_smt_symbol(head_raw);
                    if (head == "forall" || head == "exists")
                        && items.len() == 3
                        && let Some(decls) = items[1].as_list()
                    {
                        let mut nb = bound.clone();
                        for decl in decls {
                            if let Some(pair) = decl.as_list()
                                && pair.len() == 2
                                && let Some(var) = pair[0].as_symbol()
                            {
                                nb.insert(canonical_smt_symbol(var));
                            }
                        }
                        walk(&items[2], &nb, out);
                        return;
                    }
                    if is_smt_builtin_symbol(&head) {
                        start = 1;
                    }
                }
                for ch in &items[start..] {
                    walk(ch, bound, out);
                }
            }
        }
    }
    let mut out = HashSet::new();
    walk(e, &HashSet::new(), &mut out);
    out
}

fn is_list_with_head(e: &SmtExpr, want: &str) -> bool {
    e.as_list()
        .and_then(|items| items.first())
        .and_then(SmtExpr::as_symbol)
        .is_some_and(|s| canonical_smt_symbol(s) == want)
}

fn is_negation_expr(e: &SmtExpr) -> bool {
    is_list_with_head(e, "not") && e.as_list().is_some_and(|l| l.len() == 2)
}

fn is_trivial_tautology(e: &SmtExpr) -> bool {
    let owned = normalize_smt_for_soundness("tautology", e).ok();
    let e = owned.as_ref().unwrap_or(e);
    if is_bool_const(e, "true") {
        return true;
    }
    let Some(items) = e.as_list() else {
        return false;
    };
    let Some(head_raw) = items.first().and_then(SmtExpr::as_symbol) else {
        return false;
    };
    match canonical_smt_symbol(head_raw).as_str() {
        "not" => items.len() == 2 && is_trivial_contradiction(&items[1]),
        "or" => {
            for (i, arg) in items[1..].iter().enumerate() {
                if is_trivial_tautology(arg) {
                    return true;
                }
                for other in &items[1 + i + 1..] {
                    if are_complementary_disjuncts(arg, other) {
                        return true;
                    }
                }
            }
            false
        }
        "and" => items.len() > 1 && items[1..].iter().all(is_trivial_tautology),
        "=" => items.len() == 3 && render_smt_expr(&items[1]) == render_smt_expr(&items[2]),
        _ => false,
    }
}

fn is_trivial_contradiction(e: &SmtExpr) -> bool {
    if is_bool_const(e, "false") {
        return true;
    }
    let Some(items) = e.as_list() else {
        return false;
    };
    let Some(head_raw) = items.first().and_then(SmtExpr::as_symbol) else {
        return false;
    };
    match canonical_smt_symbol(head_raw).as_str() {
        "not" => items.len() == 2 && is_bool_const(&items[1], "true"),
        "and" => items[1..].iter().any(is_trivial_contradiction),
        "=" => {
            items.len() == 3
                && ((is_bool_const(&items[1], "true") && is_bool_const(&items[2], "false"))
                    || (is_bool_const(&items[1], "false") && is_bool_const(&items[2], "true")))
        }
        "distinct" => {
            items.len() == 3
                && ((is_bool_const(&items[1], "true") && is_bool_const(&items[2], "true"))
                    || (is_bool_const(&items[1], "false") && is_bool_const(&items[2], "false")))
        }
        "=>" => {
            items.len() == 3
                && is_bool_const(&items[1], "true")
                && is_trivial_contradiction(&items[2])
        }
        _ => false,
    }
}

fn canonical_smt_symbol(atom: &str) -> String {
    let s = if atom.len() >= 2 && atom.starts_with('|') && atom.ends_with('|') {
        &atom[1..atom.len() - 1]
    } else {
        atom
    };
    s.to_ascii_lowercase()
}

fn reject_command_heads(field: &str, e: &SmtExpr) -> Result<(), OathError> {
    let Some(items) = e.as_list() else {
        return Ok(());
    };
    if let Some(head_raw) = items.first().and_then(SmtExpr::as_symbol) {
        let head = canonical_smt_symbol(head_raw);
        if is_forbidden_formula_command(&head) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                format!("{field} contains forbidden SMT-LIB command {head:?}"),
                false,
            ));
        }
    }
    for child in items {
        reject_command_heads(field, child)?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum SmtToken {
    LParen,
    RParen,
    Atom(String),
    Str(String),
}

fn lex_smt_lib(field: &str, s: &str) -> Result<Vec<SmtToken>, OathError> {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < n {
        let c = bytes[i];
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
            continue;
        }
        if c == b';' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'(' {
            tokens.push(SmtToken::LParen);
            i += 1;
            continue;
        }
        if c == b')' {
            tokens.push(SmtToken::RParen);
            i += 1;
            continue;
        }
        if c == b'"' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < n {
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("{field} has unclosed SMT-LIB string literal"),
                    false,
                ));
            }
            tokens.push(SmtToken::Str(s[start..i].to_string()));
            continue;
        }
        if c == b'|' {
            let start = i;
            i += 1;
            let mut closed = false;
            while i < n {
                if bytes[i] == b'\\' {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        format!("{field} contains illegal backslash in quoted SMT-LIB symbol"),
                        false,
                    ));
                }
                if bytes[i] == b'|' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("{field} has unclosed quoted SMT-LIB symbol"),
                    false,
                ));
            }
            tokens.push(SmtToken::Atom(s[start..i].to_string()));
            continue;
        }
        let start = i;
        while i < n
            && !matches!(
                bytes[i],
                b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b';' | b'"' | b'|'
            )
        {
            i += 1;
        }
        tokens.push(SmtToken::Atom(s[start..i].to_string()));
    }
    Ok(tokens)
}

fn parse_smt_lib_exprs(field: &str, s: &str) -> Result<Vec<SmtExpr>, OathError> {
    let tokens = lex_smt_lib(field, s)?;
    let mut pos = 0usize;

    fn parse_one(field: &str, tokens: &[SmtToken], pos: &mut usize) -> Result<SmtExpr, OathError> {
        let tok = &tokens[*pos];
        *pos += 1;
        match tok {
            SmtToken::LParen => {
                let mut list = Vec::new();
                loop {
                    if *pos >= tokens.len() {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_INVALID_SIGNATURE_OR_SCHEMA,
                            format!("{field} has unclosed '(' in SMT-LIB expression"),
                            false,
                        ));
                    }
                    if matches!(tokens[*pos], SmtToken::RParen) {
                        *pos += 1;
                        return Ok(SmtExpr::List(list));
                    }
                    list.push(parse_one(field, tokens, pos)?);
                }
            }
            SmtToken::RParen => Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("{field} has unbalanced closing parenthesis"),
                false,
            )),
            SmtToken::Str(text) => Ok(SmtExpr::Atom {
                is_str: true,
                text: text.clone(),
            }),
            SmtToken::Atom(text) => Ok(SmtExpr::Atom {
                is_str: false,
                text: text.clone(),
            }),
        }
    }

    let mut out = Vec::new();
    while pos < tokens.len() {
        out.push(parse_one(field, &tokens, &mut pos)?);
    }
    Ok(out)
}

fn sanitize_comment(s: &str) -> String {
    s.trim().replace(['\r', '\n'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::EnvelopeVerifier;
    use crate::spec::closure::compute_affected_closure;
    use crate::spec::graph::{
        parse_contract_graph, validate_graph, ContractGraph, DependencyEdge, DomainFact,
        MappingEntry, MutualDependencyGroup, Node, NodeType, SCHEMA_VERSION_SPEC_CHANGE,
    };
    use crate::spec::lineage::{verify_strict_lineage, SpecLineageLink, StrictConfig};
    use crate::types::{
        DSSEEnvelope, InTotoStatement, InTotoSubject, SignerIdentity, DSSE_PAYLOAD_TYPE_IN_TOTO,
        IN_TOTO_STATEMENT_TYPE_V1, PREDICATE_TYPE_SPEC_CHANGE, REASON_DUPLICATE_JSON_KEY,
        REASON_PROHIBITED_CONTROL_MUTATION, REASON_SPEC_ADVANCED, REASON_SPEC_MISMATCH,
        SSHSIG_NAMESPACE_SPEC,
    };
    use chrono::{DateTime, Utc};
    use serde_json::value::RawValue;
    use std::collections::BTreeMap;

    fn base_valid_graph() -> ContractGraph {
        ContractGraph {
            schema_version: SCHEMA_VERSION_SPEC_CHANGE.into(),
            project_id: "proj-oath".into(),
            graph_id: "graph-1".into(),
            revision: "rev-1".into(),
            domain_facts: vec![
                DomainFact {
                    id: "fact-a".into(),
                    content: "inputs are UTF-8".into(),
                    ..Default::default()
                },
                DomainFact {
                    id: "fact-b".into(),
                    content: "timers are monotonic".into(),
                    ..Default::default()
                },
            ],
            definitions: BTreeMap::from([(
                "valid_key".into(),
                "non-empty ASCII identifier".into(),
            )]),
            nodes: vec![
                Node {
                    guarantees: vec!["safe(state)".into()],
                    fact_refs: vec!["fact-a".into()],
                    ..Node::new("goal-root", NodeType::CompositeGoal, "System preserves safety")
                },
                Node {
                    parent_id: "goal-root".into(),
                    assumptions: vec!["utf8_check_enabled".into()],
                    guarantees: vec!["reject_invalid_utf8".into()],
                    fact_refs: vec!["fact-a".into()],
                    definition_refs: vec!["valid_key".into()],
                    required_cases: vec!["TestParserInvalidUTF8".into()],
                    ..Node::new("leaf-a", NodeType::FormalLeaf, "Parser rejects invalid UTF-8")
                },
                Node {
                    assumptions: vec!["monotonic_clock".into()],
                    guarantees: vec!["t2 >= t1".into()],
                    fact_refs: vec!["fact-b".into()],
                    required_cases: vec!["TestMonotonicTimer".into()],
                    ..Node::new("leaf-b", NodeType::FormalLeaf, "Timer never goes backwards")
                },
                Node {
                    assumptions: vec!["reject_invalid_utf8".into()],
                    guarantees: vec!["downstream_safe".into()],
                    ..Node::new("leaf-c", NodeType::FormalLeaf, "Consumer of leaf-a")
                },
            ],
            edges: vec![DependencyEdge {
                id: "edge-a-c".into(),
                name: "validated_input".into(),
                provider_id: "leaf-a".into(),
                consumer_id: "leaf-c".into(),
                shared_conditions: vec!["single_thread".into()],
                fact_refs: vec!["fact-a".into()],
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn assert_gate(err: OathError, want_status: GateStatus, want_reason: &str) {
        match err {
            OathError::Gate {
                status,
                reason_code,
                ..
            } => {
                assert_eq!(status, want_status, "reason={reason_code}");
                assert_eq!(reason_code, want_reason);
            }
            other => panic!("expected Gate error, got {other:?}"),
        }
    }

    struct MockSpecVerifier;
    impl EnvelopeVerifier for MockSpecVerifier {
        fn verify_envelope_quorum(
            &self,
            env: &DSSEEnvelope,
            _namespace: &str,
            allowed: &[SignerIdentity],
            allowed_roles: &[&str],
            _min_quorum: usize,
            _now: DateTime<Utc>,
        ) -> Result<(InTotoStatement, Vec<SignerIdentity>), OathError> {
            let s = allowed
                .iter()
                .find(|s| !s.revoked && allowed_roles.contains(&s.role.as_str()))
                .ok_or_else(|| {
                    OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        "no authorized signer",
                        false,
                    )
                })?;
            let stmt: InTotoStatement = serde_json::from_str(&env.payload).map_err(|e| {
                OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    e.to_string(),
                    false,
                )
            })?;
            Ok((stmt, vec![s.clone()]))
        }
    }

    #[test]
    fn validate_graph_rejections_and_mutual_groups() {
        validate_graph(&base_valid_graph()).unwrap();

        let mut g = base_valid_graph();
        g.schema_version = "oath.spec-change.v99".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let mut g = base_valid_graph();
        g.nodes.push(Node::new("leaf-a", NodeType::FormalLeaf, "dup"));
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let mut g = base_valid_graph();
        let e0 = g.edges[0].clone();
        g.edges.push(e0);
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let mut g = base_valid_graph();
        g.nodes[1].parent_id = "nonexistent".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let mut g = base_valid_graph();
        g.edges[0].consumer_id = "ghost".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let mut g = base_valid_graph();
        g.nodes[1].fact_refs = vec!["missing-fact".into()];
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let mut g = base_valid_graph();
        g.nodes[0].parent_id = "leaf-a".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        // Inline exec & self-certified & hidden material.
        let mut g = base_valid_graph();
        g.nodes[1].statement = "run $(rm -rf /)".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
        );
        let mut g = base_valid_graph();
        g.nodes[1].exec_command = "echo pwned".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
        );
        let mut g = base_valid_graph();
        g.nodes[1].self_certified = true;
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
        let mut g = base_valid_graph();
        g.nodes[1].verdict = "pass".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
        let mut g = base_valid_graph();
        g.hidden_material_ref = "secret://answer-keys".into();
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
        let mut g = base_valid_graph();
        g.nodes[1].hidden = true;
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );

        // Mutual cycle without covering group rejected, with covering group accepted.
        let mut g = base_valid_graph();
        g.edges.push(DependencyEdge {
            id: "edge-c-a".into(),
            name: "feedback".into(),
            provider_id: "leaf-c".into(),
            consumer_id: "leaf-a".into(),
            ..Default::default()
        });
        assert_gate(
            validate_graph(&g).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );
        g.mutual_groups.push(MutualDependencyGroup {
            id: "mg-1".into(),
            node_ids: vec!["leaf-a".into(), "leaf-c".into()],
            composition_rule: "assume_guarantee_induction".into(),
            justification: "bounded round counter".into(),
        });
        validate_graph(&g).unwrap();

        // P1-13: Self-loop rejected even when covered by mutual_groups.
        let mut g_self = base_valid_graph();
        g_self.edges.push(DependencyEdge {
            id: "edge-self".into(),
            name: "self".into(),
            provider_id: "leaf-a".into(),
            consumer_id: "leaf-a".into(),
            ..Default::default()
        });
        g_self.mutual_groups.push(MutualDependencyGroup {
            id: "mg-self".into(),
            node_ids: vec!["leaf-a".into(), "leaf-c".into()],
            composition_rule: "induct".into(),
            justification: "test".into(),
        });
        assert_gate(
            validate_graph(&g_self).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        // Strict JSON rejects duplicate keys.
        let dup_json = br#"{"schema_version":"oath.spec-change.v1","schema_version":"oath.spec-change.v1","project_id":"p","graph_id":"g","revision":"r","nodes":[]}"#;
        assert_gate(
            parse_contract_graph(dup_json).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_DUPLICATE_JSON_KEY,
        );

        // Additional P1-13 checks.
        let mut g_empty = base_valid_graph();
        g_empty.nodes[1].statement = "   ".into();
        assert_gate(
            validate_graph(&g_empty).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );
        let mut g_map = base_valid_graph();
        g_map.nodes[1].mappings = vec![MappingEntry {
            source_id: "s1".into(),
            target_id: "$(id)".into(),
            kind: "k".into(),
        }];
        assert_gate(
            validate_graph(&g_map).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_PROHIBITED_CONTROL_MUTATION,
        );
        let mut g_strict = base_valid_graph();
        g_strict.strict = Some(StrictConfig {
            enabled: false,
            ..Default::default()
        });
        assert_gate(
            validate_graph(&g_strict).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );
    }

    #[test]
    fn compute_affected_closure_r05_r11_r17_r35() {
        let old_g = base_valid_graph();

        let mut new_g = base_valid_graph();
        new_g.revision = "rev-2".into();
        new_g.nodes[1].guarantees = vec!["reject_invalid_utf8_and_surrogates".into()];
        let cl = compute_affected_closure(&old_g, &new_g).unwrap();
        assert!(!cl.global_invalidated);
        for id in ["leaf-a", "goal-root", "leaf-c"] {
            assert!(cl.is_node_affected(id), "{id} must be affected");
        }
        assert!(cl.is_edge_affected("edge-a-c"));
        assert!(!cl.is_node_affected("leaf-b"));

        let mut new_g2 = base_valid_graph();
        new_g2.revision = "rev-3".into();
        new_g2.edges.clear();
        let cl2 = compute_affected_closure(&old_g, &new_g2).unwrap();
        assert!(cl2.is_node_affected("leaf-a") && cl2.is_node_affected("leaf-c") && cl2.is_node_affected("goal-root"));
        assert!(cl2.is_edge_affected("edge-a-c"));
        assert!(!cl2.is_node_affected("leaf-b"));

        let mut new_g3 = base_valid_graph();
        new_g3.revision = "rev-4".into();
        new_g3.domain_facts[1].content = "timers are monotonic with 1ms resolution".into();
        let cl3 = compute_affected_closure(&old_g, &new_g3).unwrap();
        assert!(cl3.is_node_affected("leaf-b"));
        assert!(!cl3.is_node_affected("leaf-a") && !cl3.is_node_affected("leaf-c") && !cl3.is_node_affected("goal-root"));

        // P0-26: R35 UncertainIndependence on untouched node must be marked affected.
        let mut old_u = base_valid_graph();
        old_u.nodes[2].uncertain_independence = true;
        let mut new_u = base_valid_graph();
        new_u.revision = "rev-2".into();
        new_u.nodes[2].uncertain_independence = true;
        new_u.nodes[1].guarantees = vec!["changed".into()];
        let cl_u = compute_affected_closure(&old_u, &new_u).unwrap();
        assert!(cl_u.is_node_affected("leaf-a") && cl_u.is_node_affected("leaf-b"));

        // P0-26: R35 transitively reached UncertainIndependence widens globally.
        let mut old_u2 = base_valid_graph();
        old_u2.nodes[3].uncertain_independence = true;
        let mut new_u2 = base_valid_graph();
        new_u2.revision = "rev-2".into();
        new_u2.nodes[3].uncertain_independence = true;
        new_u2.nodes[1].guarantees = vec!["changed".into()];
        let cl_u2 = compute_affected_closure(&old_u2, &new_u2).unwrap();
        assert!(cl_u2.global_invalidated && cl_u2.is_node_affected("leaf-b"));
    }

    #[test]
    fn verify_strict_lineage_r12() {
        let raw = br#"{"spec":"strict-v1"}"#;
        let raw_sha = sha256_hex(raw);
        let sign_link = |commit: &str, parent: &str, sha: &str| -> DSSEEnvelope {
            let pred = serde_json::json!({
                "commit_oid": commit,
                "parent_commit_oid": parent,
                "raw_sha256": sha,
            });
            let stmt = InTotoStatement {
                statement_type: IN_TOTO_STATEMENT_TYPE_V1.into(),
                subject: vec![InTotoSubject {
                    name: "spec.json".into(),
                    digest: BTreeMap::from([("sha256".into(), sha.into())]),
                }],
                predicate_type: PREDICATE_TYPE_SPEC_CHANGE.into(),
                predicate: RawValue::from_string(pred.to_string()).unwrap(),
            };
            DSSEEnvelope {
                payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.into(),
                payload: serde_json::to_string(&stmt).unwrap(),
                signatures: vec![],
            }
        };
        let env1 = sign_link("commit-1", "", &raw_sha);
        let env2 = sign_link("commit-2", "commit-1", &raw_sha);
        let cfg = StrictConfig {
            enabled: true,
            expected_spec_commit: "commit-2".into(),
            expected_raw_sha256: raw_sha.clone(),
            require_crypto_env: true,
            signed_envelope: Some(env2.clone()),
            allowed_signers: vec![SignerIdentity {
                principal: "alice".into(),
                role: "maintainer".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                namespaces: vec![SSHSIG_NAMESPACE_SPEC.into()],
                ..Default::default()
            }],
            evaluation_time: Some(Utc::now()),
            lineage: vec![
                SpecLineageLink {
                    commit_oid: "commit-1".into(),
                    parent_commit_oid: String::new(),
                    raw_sha256: raw_sha.clone(),
                    signature_present: true,
                    envelope: Some(env1.clone()),
                },
                SpecLineageLink {
                    commit_oid: "commit-2".into(),
                    parent_commit_oid: "commit-1".into(),
                    raw_sha256: raw_sha.clone(),
                    signature_present: true,
                    envelope: Some(env2),
                },
            ],
            required_signer_roles: vec![],
        };
        let v = MockSpecVerifier;
        verify_strict_lineage(Some(&cfg), &v, "commit-2", raw).unwrap();

        assert_gate(
            verify_strict_lineage(Some(&cfg), &v, "commit-2", br#"{"spec":"tampered"}"#).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
        );
        assert_gate(
            verify_strict_lineage(Some(&cfg), &v, "commit-3", raw).unwrap_err(),
            GateStatus::Stale,
            REASON_SPEC_ADVANCED,
        );

        let mut no_env = cfg.clone();
        no_env.require_crypto_env = false;
        no_env.signed_envelope = None;
        no_env.lineage[0].envelope = None;
        no_env.lineage[1].envelope = None;
        assert_gate(
            verify_strict_lineage(Some(&no_env), &v, "commit-2", raw).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let mut replayed = cfg.clone();
        replayed.signed_envelope = Some(env1.clone());
        replayed.lineage[1].envelope = Some(env1);
        assert_gate(
            verify_strict_lineage(Some(&replayed), &v, "commit-2", raw).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
        );

        let bad_parent_env = sign_link("commit-2", "wrong-parent", &raw_sha);
        let mut bad_pred = cfg;
        bad_pred.signed_envelope = Some(bad_parent_env.clone());
        bad_pred.lineage[1].envelope = Some(bad_parent_env);
        assert_gate(
            verify_strict_lineage(Some(&bad_pred), &v, "commit-2", raw).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_SPEC_MISMATCH,
        );
    }

    #[test]
    fn generate_roundtrip_queries_r16_and_r2_p0_1_regressions() {
        // Bare backtranslation rejected.
        assert_gate(
            generate_roundtrip_queries(&RoundtripInput {
                leaf_id: "leaf-a".into(),
                blind_backtranslation: "x is positive".into(),
                comparison_hash: "a".repeat(64),
                reported_pass: true,
                ..Default::default()
            })
            .unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_INVALID_SIGNATURE_OR_SCHEMA,
        );

        let valid = RoundtripInput {
            leaf_id: "leaf-a".into(),
            shared_signature: "(declare-const x Int)".into(),
            domain: "(assert (> x 0))".into(),
            original_formula_bytes: b"(>= (+ x 1) 2)".to_vec(),
            blind_backtranslation: "x plus one is at least two".into(),
            reconstructed_formula_bytes: b"(>= (+ x 1) 2)".to_vec(),
            premise_formula_bytes: b"(> x 0)".to_vec(),
            original_excluded_from_reconstruction: true,
            reconstruction_context_included: vec![
                "shared_signature".into(),
                "domain".into(),
                "blind_backtranslation".into(),
            ],
            statement_mappings: vec![StatementMapping {
                statement_id: "stmt-1".into(),
                node_id: "leaf-a".into(),
                formula_term: "(>= (+ x 1) 2)".into(),
                kind: "guarantee".into(),
            }],
            required_statement_ids: vec!["stmt-1".into()],
            ..Default::default()
        };
        let q1 = generate_roundtrip_queries(&valid).unwrap();
        let q2 = generate_roundtrip_queries(&valid).unwrap();
        assert!(!q1.used_translation_llm);
        assert_eq!(q1.equivalence_expected, "unsat");
        assert!(q1
            .equivalence_query
            .contains("(assert (not (= _oath_orig _oath_recon)))"));
        assert_eq!(q1.premise_sat_expected, "sat");
        assert_eq!(q1.premise_non_tautology_expected, "sat");
        assert!(q1.premise_non_tautology_query.contains("(assert (not"));
        assert_eq!(q1.equivalence_query_sha256, q2.equivalence_query_sha256);
        assert_eq!(q1.premise_sat_query_sha256, q2.premise_sat_query_sha256);

        // Leaked context, excluded=false, forbidden commands, quoted commands, bad domain.
        let mut leaked = valid.clone();
        leaked.reconstruction_context_included = vec!["original_formula".into()];
        assert_gate(
            generate_roundtrip_queries(&leaked).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
        let mut bad_cmd = valid.clone();
        bad_cmd.original_formula_bytes = b"(and true (|check-sat|))".to_vec();
        assert_gate(
            generate_roundtrip_queries(&bad_cmd).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );
        let mut bad_dom = valid.clone();
        bad_dom.domain = "(assert (not true))".into();
        assert_gate(
            generate_roundtrip_queries(&bad_dom).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );

        // Bare logic identifier normalized and precedes declare-const.
        let mut bare_logic = valid.clone();
        bare_logic.domain = "QF_LIA".into();
        bare_logic.original_formula_bytes = b"(> x 0) ; orig comment".to_vec();
        bare_logic.reconstructed_formula_bytes = b"(> x 0) ; recon comment".to_vec();
        bare_logic.premise_formula_bytes = b"(> x 0) ; prem comment".to_vec();
        let rq = generate_roundtrip_queries(&bare_logic).unwrap();
        let il = rq.equivalence_query.find("(set-logic QF_LIA)").unwrap();
        let id = rq.equivalence_query.find("(declare-const x Int)").unwrap();
        assert!(il < id);
        parse_smt_lib_exprs("eq", &rq.equivalence_query).unwrap();
        parse_smt_lib_exprs("sat", &rq.premise_sat_query).unwrap();

        // R2-P0-1: ALL 11 vacuous implication rewrites rejected under premise_free_rule=true.
        let imp_base = RoundtripInput {
            leaf_id: "leaf-imp".into(),
            shared_signature: "(declare-const x Int)\n(declare-const y Int)".into(),
            domain: "QF_LIA".into(),
            original_formula_bytes: b"(=> (and (> x 0) (< x 0)) (>= y 0))".to_vec(),
            blind_backtranslation: "if impossible then y >= 0".into(),
            reconstructed_formula_bytes: b"(=> (and (> x 0) (< x 0)) (>= y 0))".to_vec(),
            original_excluded_from_reconstruction: true,
            statement_mappings: vec![StatementMapping {
                statement_id: "stmt-imp".into(),
                node_id: "leaf-imp".into(),
                formula_term: "(=> (and (> x 0) (< x 0)) (>= y 0))".into(),
                kind: "guarantee".into(),
            }],
            required_statement_ids: vec!["stmt-imp".into()],
            ..Default::default()
        };
        assert_gate(
            generate_roundtrip_queries(&imp_base).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_REQUIRED_CASE_MISSING,
        );

        let rewrites = [
            "(=> (and (> x 0) (< x 0)) (>= y 0))",
            "(let ((p (=> (and (> x 0) (< x 0)) (>= y 0)))) p)",
            "(not (not (=> (and (> x 0) (< x 0)) (>= y 0))))",
            "(or (not (and (> x 0) (< x 0))) (>= y 0))",
            "(ite (and (> x 0) (< x 0)) (>= y 0) true)",
            "(not (and (and (> x 0) (< x 0)) (not (>= y 0))))",
            "(let ((na (not (and (> x 0) (< x 0))))) (or na (>= y 0)))",
            "(let ((nb (not (>= y 0)))) (not (and (and (> x 0) (< x 0)) nb)))",
            "(ite (and (> x 0) (< x 0)) (>= y 0) (not false))",
            "(let ((t true)) (ite (and (> x 0) (< x 0)) (>= y 0) t))",
            "(or (= (and (> x 0) (< x 0)) false) (>= y 0))",
            "(or (distinct (and (> x 0) (< x 0)) true) (>= y 0))",
            "(= (and (and (> x 0) (< x 0)) (>= y 0)) (and (> x 0) (< x 0)))",
            "(= (or (and (> x 0) (< x 0)) (>= y 0)) (>= y 0))",
            "(xor true (and (and (> x 0) (< x 0)) (not (>= y 0))))",
            "(not (and (and (> x 0) (< x 0)) (= (>= y 0) false)))",
            "(or (<= x 0) (>= x 0) (>= y 0))",
        ];
        for formula in rewrites {
            let mut input = imp_base.clone();
            input.original_formula_bytes = formula.as_bytes().to_vec();
            input.reconstructed_formula_bytes = formula.as_bytes().to_vec();
            input.premise_free_rule = true;
            assert!(
                generate_roundtrip_queries(&input).is_err(),
                "vacuous rewrite bypassed premise_free_rule: {formula}"
            );
        }

        // Tautologies rejected as premise_formula_bytes.
        for taut in [
            "true",
            "(not false)",
            "(= x x)",
            "(not (not (not false)))",
            "(let ((t true)) t)",
            "(distinct true false)",
            "(xor true false)",
            "(= (not false) true)",
        ] {
            let mut input = imp_base.clone();
            input.premise_formula_bytes = taut.as_bytes().to_vec();
            assert!(
                generate_roundtrip_queries(&input).is_err(),
                "tautology bypassed premise_formula_bytes: {taut}"
            );
        }

        // Unrelated dummy premise sharing no free symbol with antecedent rejected.
        let mut dummy = imp_base.clone();
        dummy.shared_signature =
            "(declare-const x Int)\n(declare-const y Int)\n(declare-const z Int)".into();
        dummy.premise_formula_bytes = b"(> z 0)".to_vec();
        assert_gate(
            generate_roundtrip_queries(&dummy).unwrap_err(),
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
        );

        // Explicit precondition succeeds.
        let mut explicit = imp_base;
        explicit.premise_formula_bytes = b"(and (> x 0) (< x 0))".to_vec();
        let rq_imp = generate_roundtrip_queries(&explicit).unwrap();
        assert!(
            rq_imp.premise_sat_query.contains("(and (> x 0) (< x 0))")
                && !rq_imp.premise_sat_query.contains("=>")
        );
    }
}
