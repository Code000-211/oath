//! Opt-in project-specific policy rules matching `profiles/project-rules/cargo_bump.go` (R25).

use crate::diff::GitDiffEntry;
use crate::types::{
    safe_reason_code, GateStatus, REASON_CONTROL_CHANGE_UNAPPROVED,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Identifies the opt-in Moebius coordinated Cargo version-bump rule (R25).
pub const RULE_ID_CARGO_VERSION_BUMP: &str = "cargo-coordinated-version-bump/v1";

fn semver_strict_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$",
        )
        .expect("valid semver regex")
    })
}

fn is_valid_version(v: &str) -> bool {
    semver_strict_re().is_match(v)
}

/// Reports whether a project-specific rule authorized a narrow change class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleDecision {
    pub rule_id: String,
    pub allowed: bool,
    pub status: GateStatus,
    pub reason_code: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub old_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub new_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updated_crates: Vec<String>,
}

fn reject(status: GateStatus, code: &str, detail: impl Into<String>) -> RuleDecision {
    RuleDecision {
        rule_id: RULE_ID_CARGO_VERSION_BUMP.to_string(),
        allowed: false,
        status,
        reason_code: safe_reason_code(code).to_string(),
        detail: detail.into(),
        old_version: String::new(),
        new_version: String::new(),
        updated_crates: Vec::new(),
    }
}

/// Verifies the opt-in coordinated Cargo version-bump pattern (R25).
///
/// Active ONLY when `enabled == true`; otherwise returns blocked as a standard control change.
pub fn evaluate_cargo_version_bump(
    enabled: bool,
    diff: &[GitDiffEntry],
    old_cargo_toml: &[u8],
    new_cargo_toml: &[u8],
    old_cargo_lock: &[u8],
    new_cargo_lock: &[u8],
) -> RuleDecision {
    if !enabled {
        return RuleDecision {
            rule_id: RULE_ID_CARGO_VERSION_BUMP.to_string(),
            allowed: false,
            status: GateStatus::ReviewRequired,
            reason_code: REASON_CONTROL_CHANGE_UNAPPROVED.to_string(),
            detail: "coordinated Cargo version-bump rule is not opted in; treating as standard control change".to_string(),
            old_version: String::new(),
            new_version: String::new(),
            updated_crates: Vec::new(),
        };
    }

    // Verify exact diff set: ONLY modified Cargo.toml and Cargo.lock (no split edits,
    // no mixed edits, no symlinks/mode changes).
    if diff.is_empty() {
        return reject(
            GateStatus::ReviewRequired,
            REASON_CONTROL_CHANGE_UNAPPROVED,
            "empty diff cannot satisfy coordinated Cargo version-bump rule",
        );
    }
    let mut saw_toml = false;
    let mut saw_lock = false;
    for d in diff {
        let path = if d.new_path.is_empty() {
            d.old_path.as_str()
        } else {
            d.new_path.as_str()
        };
        if !d.symlink_target.is_empty() || d.new_mode == "120000" || d.old_mode == "120000" {
            return reject(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                format!("symlink prohibited in Cargo version bump: {path:?}"),
            );
        }
        if d.status != "M"
            || (!d.old_mode.is_empty() && !d.new_mode.is_empty() && d.old_mode != d.new_mode)
        {
            return reject(
                GateStatus::ReviewRequired,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                format!(
                    "non-modification change {:?} on {path:?} disqualifies coordinated version bump",
                    d.status
                ),
            );
        }
        match path {
            "Cargo.toml" => saw_toml = true,
            "Cargo.lock" => saw_lock = true,
            _ => {
                return reject(
                    GateStatus::ReviewRequired,
                    REASON_CONTROL_CHANGE_UNAPPROVED,
                    format!(
                        "mixed control/source change {path:?} outside {{Cargo.toml, Cargo.lock}}"
                    ),
                );
            }
        }
    }
    if !saw_toml || !saw_lock {
        return reject(
            GateStatus::ReviewRequired,
            REASON_CONTROL_CHANGE_UNAPPROVED,
            "split edit rejected: both Cargo.toml and Cargo.lock must be updated together",
        );
    }

    let old_toml = match parse_toml_strict(old_cargo_toml) {
        Ok(t) => t,
        Err(e) => {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid old Cargo.toml: {e}"),
            );
        }
    };
    let new_toml = match parse_toml_strict(new_cargo_toml) {
        Ok(t) => t,
        Err(e) => {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid new Cargo.toml: {e}"),
            );
        }
    };
    let old_lock = match parse_toml_strict(old_cargo_lock) {
        Ok(t) => t,
        Err(e) => {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid old Cargo.lock: {e}"),
            );
        }
    };
    let new_lock = match parse_toml_strict(new_cargo_lock) {
        Ok(t) => t,
        Err(e) => {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("invalid new Cargo.lock: {e}"),
            );
        }
    };

    // Verify workspace.package.version exists and genuinely changed.
    let old_ver = get_nested_string(&old_toml.value, &["workspace", "package", "version"]);
    let new_ver = get_nested_string(&new_toml.value, &["workspace", "package", "version"]);
    let (old_ver, new_ver) = match (old_ver, new_ver) {
        (Some(ov), Some(nv)) if is_valid_version(ov) && is_valid_version(nv) => {
            (ov.to_string(), nv.to_string())
        }
        _ => {
            return reject(
                GateStatus::ReviewRequired,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                "missing or invalid workspace.package.version",
            );
        }
    };
    if old_ver == new_ver {
        return reject(
            GateStatus::ReviewRequired,
            REASON_CONTROL_CHANGE_UNAPPROVED,
            "workspace.package.version did not change",
        );
    }

    // Check root keys and tables in Cargo.toml.
    let mut local_crate_names = BTreeSet::new();
    let old_top = &old_toml.value;
    let new_top = &new_toml.value;

    let all_top_keys: BTreeSet<&str> = old_top
        .keys()
        .chain(new_top.keys())
        .map(String::as_str)
        .collect();

    for key in all_top_keys {
        let ov = old_top.get(key);
        let nv = new_top.get(key);
        match key {
            "workspace" => {
                if let Err(msg) =
                    verify_workspace_table(ov, nv, &old_ver, &new_ver, &mut local_crate_names)
                {
                    return reject(
                        GateStatus::ReviewRequired,
                        REASON_CONTROL_CHANGE_UNAPPROVED,
                        msg,
                    );
                }
            }
            "package" => {
                let ot = ov.and_then(toml::Value::as_table);
                let nt = nv.and_then(toml::Value::as_table);
                if (ov.is_some() && ot.is_none()) || (nv.is_some() && nt.is_none()) {
                    return reject(
                        GateStatus::ReviewRequired,
                        REASON_CONTROL_CHANGE_UNAPPROVED,
                        "Cargo.toml table [package] modified outside coordinated version bump",
                    );
                }
                if ot.is_some() || nt.is_some() {
                    let ws_inherited = ot
                        .and_then(|t| t.get("version"))
                        .and_then(toml::Value::as_table)
                        .is_some_and(|vt| {
                            vt.len() == 1
                                && vt.get("workspace") == Some(&toml::Value::Boolean(true))
                        });
                    let root_must_change = !ws_inherited
                        && ot
                            .and_then(|t| t.get("version"))
                            .and_then(toml::Value::as_str)
                            == Some(old_ver.as_str());
                    if let Err(msg) = verify_table_only_version_changed(
                        "package",
                        ot,
                        nt,
                        &old_ver,
                        &new_ver,
                        root_must_change,
                    ) {
                        return reject(
                            GateStatus::ReviewRequired,
                            REASON_CONTROL_CHANGE_UNAPPROVED,
                            msg,
                        );
                    }
                    if let Some(name) = ot
                        .and_then(|t| t.get("name"))
                        .and_then(toml::Value::as_str)
                    {
                        local_crate_names.insert(name.to_string());
                    }
                }
            }
            "dependencies" | "dev-dependencies" | "build-dependencies" => {
                match verify_deps_table(key, ov, nv, &old_ver, &new_ver) {
                    Ok(names) => local_crate_names.extend(names),
                    Err(msg) => {
                        return reject(
                            GateStatus::ReviewRequired,
                            REASON_CONTROL_CHANGE_UNAPPROVED,
                            msg,
                        );
                    }
                }
            }
            _ => {
                if ov != nv {
                    // Distinguish array-of-tables (e.g. [[bin]], [[test]]) for clear error detail.
                    let is_arr_tbl = is_array_of_tables(ov) || is_array_of_tables(nv);
                    let is_tbl = ov.is_some_and(toml::Value::is_table)
                        || nv.is_some_and(toml::Value::is_table);
                    let msg = if is_arr_tbl {
                        format!(
                            "Cargo.toml array table [[{key}]] modified outside coordinated version bump"
                        )
                    } else if is_tbl {
                        format!(
                            "Cargo.toml table [{key}] modified outside coordinated version bump"
                        )
                    } else {
                        "Cargo.toml root control keys modified".to_string()
                    };
                    return reject(
                        GateStatus::ReviewRequired,
                        REASON_CONTROL_CHANGE_UNAPPROVED,
                        msg,
                    );
                }
            }
        }
    }

    // Verify no unexpected declared [[...]] array tables changed anywhere inside Cargo.toml.
    let all_decl_arrs: BTreeSet<&str> = old_toml
        .declared_arrays
        .iter()
        .chain(new_toml.declared_arrays.iter())
        .map(String::as_str)
        .collect();
    for arr_key in all_decl_arrs {
        let ov = get_dotted_value(&old_toml.value, arr_key);
        let nv = get_dotted_value(&new_toml.value, arr_key);
        if ov != nv {
            return reject(
                GateStatus::ReviewRequired,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                format!(
                    "Cargo.toml array table [[{arr_key}]] modified outside coordinated version bump"
                ),
            );
        }
    }

    // Verify Cargo.lock root keys, [metadata], and reject unexpected tables or arrays (P0-29).
    let old_lock_top = &old_lock.value;
    let new_lock_top = &new_lock.value;
    let all_lock_keys: BTreeSet<&str> = old_lock_top
        .keys()
        .chain(new_lock_top.keys())
        .map(String::as_str)
        .collect();

    for key in all_lock_keys {
        let ov = old_lock_top.get(key);
        let nv = new_lock_top.get(key);
        match key {
            "package" => {
                // Handled below; must be an array of tables.
            }
            "metadata" => {
                if ov != nv {
                    return reject(
                        GateStatus::ReviewRequired,
                        REASON_CONTROL_CHANGE_UNAPPROVED,
                        "Cargo.lock metadata/checksums modified",
                    );
                }
            }
            _ => {
                if is_array_of_tables(ov) || is_array_of_tables(nv) {
                    return reject(
                        GateStatus::ReviewRequired,
                        REASON_CONTROL_CHANGE_UNAPPROVED,
                        format!("unexpected Cargo.lock array table [[{key}]] prohibited"),
                    );
                }
                if ov.is_some_and(toml::Value::is_table) || nv.is_some_and(toml::Value::is_table) {
                    return reject(
                        GateStatus::ReviewRequired,
                        REASON_CONTROL_CHANGE_UNAPPROVED,
                        format!("unexpected Cargo.lock table [{key}] modified"),
                    );
                }
                if ov != nv {
                    return reject(
                        GateStatus::ReviewRequired,
                        REASON_CONTROL_CHANGE_UNAPPROVED,
                        "Cargo.lock header/version modified",
                    );
                }
            }
        }
    }

    // Also reject any declared non-package array table in Cargo.lock.
    for arr_key in old_lock
        .declared_arrays
        .iter()
        .chain(new_lock.declared_arrays.iter())
    {
        if arr_key != "package" {
            return reject(
                GateStatus::ReviewRequired,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                format!("unexpected Cargo.lock array table [[{arr_key}]] prohibited"),
            );
        }
    }

    // Verify Cargo.lock [[package]] entries.
    let old_pkgs = old_lock_top
        .get("package")
        .and_then(toml::Value::as_array)
        .filter(|arr| arr.iter().all(toml::Value::is_table));
    let new_pkgs = new_lock_top
        .get("package")
        .and_then(toml::Value::as_array)
        .filter(|arr| arr.iter().all(toml::Value::is_table));

    let (old_pkgs, new_pkgs) = match (old_pkgs, new_pkgs) {
        (Some(op), Some(np)) if !op.is_empty() && op.len() == np.len() => (op, np),
        _ => {
            return reject(
                GateStatus::ReviewRequired,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                "Cargo.lock package count changed",
            );
        }
    };

    // Map by unique package identity: name + "\0" + source (+ "\0" + version for third-party).
    let mut old_by_key: BTreeMap<String, &toml::map::Map<String, toml::Value>> = BTreeMap::new();
    for entry in old_pkgs {
        let Some(p) = entry.as_table() else {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "Cargo.lock package entry must be a table",
            );
        };
        let name = p
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        if name.is_empty() {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "Cargo.lock package missing name",
            );
        }
        let source = p
            .get("source")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        let mut key = format!("{name}\0{source}");
        if !source.is_empty() {
            let ver = p
                .get("version")
                .and_then(toml::Value::as_str)
                .unwrap_or_default();
            key.push('\0');
            key.push_str(ver);
        }
        if old_by_key.insert(key, p).is_some() {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("duplicate Cargo.lock package key for {name:?}"),
            );
        }
    }

    let mut updated_crates = Vec::new();
    let mut matched_old = BTreeSet::new();
    for entry in new_pkgs {
        let Some(np) = entry.as_table() else {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "Cargo.lock package entry must be a table",
            );
        };
        let name = np
            .get("name")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        if name.is_empty() {
            return reject(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "Cargo.lock package missing name",
            );
        }
        let source = np
            .get("source")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        let n_ver = np
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        let mut key = format!("{name}\0{source}");
        if !source.is_empty() {
            key.push('\0');
            key.push_str(n_ver);
        }
        let Some(op) = old_by_key.get(&key).copied() else {
            return reject(
                GateStatus::ReviewRequired,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                format!(
                    "Cargo.lock package {name:?} identity, source, or third-party version altered"
                ),
            );
        };
        matched_old.insert(key);

        let old_has_checksum = op.contains_key("checksum");
        let new_has_checksum = np.contains_key("checksum");
        let is_local = source.is_empty() && !old_has_checksum && !new_has_checksum;
        if !is_local {
            if op != np {
                return reject(
                    GateStatus::ReviewRequired,
                    REASON_CONTROL_CHANGE_UNAPPROVED,
                    format!(
                        "third-party Cargo.lock entry {name:?} modified (checksum, version, source, or deps)"
                    ),
                );
            }
            continue;
        }

        // Local workspace package: name, source, checksum, dependencies MUST be identical;
        // every local package matching old_ver (or listed as a local workspace dep) MUST bump to new_ver (P1-17).
        let o_ver = op
            .get("version")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        let must_bump = local_crate_names.contains(name) || o_ver == old_ver;
        if let Err(msg) = verify_table_only_version_changed(
            &format!("Cargo.lock:{name}"),
            Some(op),
            Some(np),
            &old_ver,
            &new_ver,
            must_bump,
        ) {
            return reject(
                GateStatus::ReviewRequired,
                REASON_CONTROL_CHANGE_UNAPPROVED,
                msg,
            );
        }
        if o_ver == old_ver && n_ver == new_ver {
            updated_crates.push(name.to_string());
        }
    }
    if matched_old.len() != old_by_key.len() {
        return reject(
            GateStatus::ReviewRequired,
            REASON_CONTROL_CHANGE_UNAPPROVED,
            "Cargo.lock package removed or renamed",
        );
    }
    if updated_crates.is_empty() {
        return reject(
            GateStatus::ReviewRequired,
            REASON_CONTROL_CHANGE_UNAPPROVED,
            "no matching local Cargo.lock entries bumped to match workspace.package.version",
        );
    }
    updated_crates.sort();

    RuleDecision {
        rule_id: RULE_ID_CARGO_VERSION_BUMP.to_string(),
        allowed: true,
        status: GateStatus::Eligible,
        reason_code: REASON_OK.to_string(),
        detail: format!(
            "verified coordinated Cargo version bump {old_ver} -> {new_ver} across {} local crate(s)",
            updated_crates.len()
        ),
        old_version: old_ver,
        new_version: new_ver,
        updated_crates,
    }
}

fn verify_workspace_table(
    ov: Option<&toml::Value>,
    nv: Option<&toml::Value>,
    old_ver: &str,
    new_ver: &str,
    local_crate_names: &mut BTreeSet<String>,
) -> Result<(), String> {
    let ot = ov.and_then(toml::Value::as_table);
    let nt = nv.and_then(toml::Value::as_table);
    let (Some(ot), Some(nt)) = (ot, nt) else {
        return Err("Cargo.toml table [workspace] modified outside coordinated version bump".to_string());
    };
    let all_keys: BTreeSet<&str> = ot.keys().chain(nt.keys()).map(String::as_str).collect();
    for key in all_keys {
        let okv = ot.get(key);
        let nkv = nt.get(key);
        match key {
            "package" => {
                let op = okv.and_then(toml::Value::as_table);
                let np = nkv.and_then(toml::Value::as_table);
                verify_table_only_version_changed(
                    "workspace.package",
                    op,
                    np,
                    old_ver,
                    new_ver,
                    true,
                )?;
            }
            "dependencies" => {
                let names = verify_deps_table(
                    "workspace.dependencies",
                    okv,
                    nkv,
                    old_ver,
                    new_ver,
                )?;
                local_crate_names.extend(names);
            }
            _ => {
                if okv != nkv {
                    return Err(format!(
                        "Cargo.toml table [workspace] field {key:?} modified outside coordinated version bump"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn verify_table_only_version_changed(
    name: &str,
    old_kv: Option<&toml::map::Map<String, toml::Value>>,
    new_kv: Option<&toml::map::Map<String, toml::Value>>,
    old_ver: &str,
    new_ver: &str,
    must_change: bool,
) -> Result<(), String> {
    let empty = toml::map::Map::new();
    let old_map = old_kv.unwrap_or(&empty);
    let new_map = new_kv.unwrap_or(&empty);
    let all_keys: BTreeSet<&str> = old_map
        .keys()
        .chain(new_map.keys())
        .map(String::as_str)
        .collect();
    let mut changed = false;
    for k in all_keys {
        let ov = old_map.get(k);
        let nv = new_map.get(k);
        if k == "version" {
            let (Some(ov), Some(nv)) = (ov, nv) else {
                return Err(format!("{name} version key added or removed"));
            };
            if ov != nv {
                let (Some(u_old), Some(u_new)) = (ov.as_str(), nv.as_str()) else {
                    return Err(format!(
                        "{name} version change does not match workspace bump {old_ver} -> {new_ver}"
                    ));
                };
                if u_old != old_ver || u_new != new_ver {
                    return Err(format!(
                        "{name} version change {u_old} -> {u_new} does not match workspace bump {old_ver} -> {new_ver}"
                    ));
                }
                changed = true;
            }
            continue;
        }
        if ov != nv {
            return Err(format!("{name} field {k:?} modified outside version bump"));
        }
    }
    if must_change && !changed {
        return Err(format!("{name} version was not updated {old_ver} -> {new_ver}"));
    }
    Ok(())
}

fn verify_deps_table(
    tbl: &str,
    ov: Option<&toml::Value>,
    nv: Option<&toml::Value>,
    old_ver: &str,
    new_ver: &str,
) -> Result<Vec<String>, String> {
    if ov.is_none() && nv.is_none() {
        return Ok(Vec::new());
    }
    let ot = ov.and_then(toml::Value::as_table);
    let nt = nv.and_then(toml::Value::as_table);
    if (ov.is_some() && ot.is_none()) || (nv.is_some() && nt.is_none()) {
        return Err(format!(
            "Cargo.toml table [{tbl}] modified outside coordinated version bump"
        ));
    }
    let empty = toml::map::Map::new();
    let old_map = ot.unwrap_or(&empty);
    let new_map = nt.unwrap_or(&empty);
    let all_deps: BTreeSet<&str> = old_map
        .keys()
        .chain(new_map.keys())
        .map(String::as_str)
        .collect();
    let mut local_names = Vec::new();
    for dep in all_deps {
        let Some(od) = old_map.get(dep) else {
            return Err(format!("[{tbl}] dependency {dep:?} added or removed"));
        };
        let Some(nd) = new_map.get(dep) else {
            return Err(format!("[{tbl}] dependency {dep:?} added or removed"));
        };
        if od == nd {
            if let Some(inline) = od.as_table()
                && inline.contains_key("path")
            {
                local_names.push(dep.to_string());
                if inline.get("version").and_then(toml::Value::as_str) == Some(old_ver) {
                    return Err(format!(
                        "[{tbl}] local dependency {dep:?} version stayed {old_ver} instead of bumping to {new_ver}"
                    ));
                }
            }
            continue;
        }
        // Changed dependency MUST be a local path dependency updating ONLY its version old_ver -> new_ver.
        let (Some(old_inline), Some(new_inline)) = (od.as_table(), nd.as_table()) else {
            return Err(format!(
                "[{tbl}] third-party or non-inline dependency {dep:?} modified"
            ));
        };
        if !old_inline.contains_key("path") {
            return Err(format!(
                "[{tbl}] third-party dependency {dep:?} (no path) modified"
            ));
        }
        if !new_inline.contains_key("path") {
            return Err(format!("[{tbl}] local dependency {dep:?} path removed"));
        }
        verify_table_only_version_changed(
            &format!("{tbl}.{dep}"),
            Some(old_inline),
            Some(new_inline),
            old_ver,
            new_ver,
            true,
        )?;
        local_names.push(dep.to_string());
    }
    Ok(local_names)
}

fn is_array_of_tables(val: Option<&toml::Value>) -> bool {
    val.and_then(toml::Value::as_array)
        .is_some_and(|arr| !arr.is_empty() && arr.iter().all(toml::Value::is_table))
}

fn get_nested_string<'a>(table: &'a toml::Table, path: &[&str]) -> Option<&'a str> {
    let mut cur: &toml::Value = table.get(*path.first()?)?;
    for seg in &path[1..] {
        cur = cur.as_table()?.get(*seg)?;
    }
    cur.as_str()
}

fn get_dotted_value<'a>(table: &'a toml::Table, dotted: &str) -> Option<&'a toml::Value> {
    let parts: Vec<&str> = dotted.split('.').collect();
    let mut cur: &toml::Value = table.get(*parts.first()?)?;
    for seg in &parts[1..] {
        cur = cur.as_table()?.get(*seg)?;
    }
    Some(cur)
}

// --- Hardened TOML parsing backed by the `toml` crate (P0-29) ---

struct ParsedToml {
    value: toml::Table,
    declared_arrays: BTreeSet<String>,
}

fn parse_toml_strict(raw: &[u8]) -> Result<ParsedToml, String> {
    let src = std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let declared_arrays = prevalidate_toml_structure(src)?;
    let value: toml::Table = toml::from_str(src).map_err(|e| e.to_string())?;
    Ok(ParsedToml {
        value,
        declared_arrays,
    })
}

/// Enforces Go's P0-29 fail-closed TOML subset rules before delegating full parsing to `toml`:
/// - rejects multiline strings (`"""` / `'''`),
/// - rejects duplicate `[table]` headers,
/// - rejects dotted/quoted/malformed table names and keys (except `[package]` `version.workspace = true|false`),
/// - rejects unclosed strings or unbalanced brackets.
fn prevalidate_toml_structure(src: &str) -> Result<BTreeSet<String>, String> {
    let mut seen_tables = BTreeSet::new();
    let mut declared_arrays = BTreeSet::new();
    let mut cur_table = String::new();
    let mut in_multiline_array = false;
    let mut array_buf = String::new();

    for (idx, raw_line) in src.split('\n').enumerate() {
        let lineno = idx + 1;
        if raw_line.contains("\"\"\"") || raw_line.contains("'''") {
            return Err(format!(
                "line {lineno}: multiline TOML strings are not supported"
            ));
        }
        let stripped = strip_toml_comment_strict(raw_line)
            .map_err(|e| format!("line {lineno}: {e}"))?;
        let line = stripped.trim();
        if line.is_empty() {
            continue;
        }
        if in_multiline_array {
            array_buf.push(' ');
            array_buf.push_str(line);
            let depth = bracket_depth_strict(&array_buf)
                .map_err(|e| format!("line {lineno}: {e}"))?;
            if depth == 0 {
                in_multiline_array = false;
                array_buf.clear();
            }
            continue;
        }
        if line.starts_with("[[") {
            if !line.ends_with("]]") {
                return Err(format!("line {lineno}: malformed array table header {line:?}"));
            }
            let name = line[2..line.len() - 2].trim();
            validate_toml_table_name(name)
                .map_err(|e| format!("line {lineno}: invalid array table header {name:?}: {e}"))?;
            cur_table.clear();
            declared_arrays.insert(name.to_string());
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!("line {lineno}: malformed table header {line:?}"));
            }
            let name = line[1..line.len() - 1].trim();
            validate_toml_table_name(name)
                .map_err(|e| format!("line {lineno}: invalid table header {name:?}: {e}"))?;
            if !seen_tables.insert(name.to_string()) {
                return Err(format!("line {lineno}: duplicate TOML table header [{name}]"));
            }
            cur_table = name.to_string();
            continue;
        }
        let Some(eq) = line.find('=') else {
            return Err(format!("line {lineno}: expected key = value, got {line:?}"));
        };
        if eq == 0 {
            return Err(format!("line {lineno}: expected key = value, got {line:?}"));
        }
        let key = line[..eq].trim();
        let val = line[eq + 1..].trim();
        if val.is_empty() {
            return Err(format!("line {lineno}: missing value for key {key:?}"));
        }
        if cur_table == "package"
            && key == "version.workspace"
            && (val == "true" || val == "false")
        {
            // Explicitly allow Cargo workspace version inheritance flag inside [package].
        } else {
            validate_toml_key(key)
                .map_err(|e| format!("line {lineno}: invalid TOML key {key:?}: {e}"))?;
        }
        let depth = bracket_depth_strict(val).map_err(|e| format!("line {lineno}: {e}"))?;
        if val.starts_with('[') && depth > 0 {
            in_multiline_array = true;
            array_buf.clear();
            array_buf.push_str(val);
        } else if depth != 0 {
            return Err(format!(
                "line {lineno}: unbalanced brackets in value for key {key:?}"
            ));
        }
    }
    if in_multiline_array {
        return Err("unclosed TOML array '['".to_string());
    }
    Ok(declared_arrays)
}

fn validate_toml_table_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("empty table name".to_string());
    }
    if name.contains(['[', ']', ' ', '\t', '\r', '\n', '"', '\'']) {
        return Err("disallowed characters or whitespace/quotes in table name".to_string());
    }
    for part in name.split('.') {
        if part.is_empty() {
            return Err("empty segment in table name".to_string());
        }
        if !part
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
        {
            return Err(format!("invalid character in table segment {part:?}"));
        }
    }
    Ok(())
}

fn validate_toml_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("empty key".to_string());
    }
    if key.contains(['.', ' ', '\t', '\r', '\n', '"', '\'', '[', ']', '{', '}']) {
        return Err("dotted, quoted, or malformed key rejected".to_string());
    }
    if !key
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        return Err(format!("invalid character in key {key:?}"));
    }
    Ok(())
}

fn strip_toml_comment_strict(line: &str) -> Result<&str, String> {
    let bytes = line.as_bytes();
    let mut in_basic = false;
    let mut in_lit = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' && in_basic {
            i += 2;
            continue;
        }
        if c == b'"' && !in_lit {
            in_basic = !in_basic;
            i += 1;
            continue;
        }
        if c == b'\'' && !in_basic {
            in_lit = !in_lit;
            i += 1;
            continue;
        }
        if c == b'#' && !in_basic && !in_lit {
            return Ok(&line[..i]);
        }
        i += 1;
    }
    if in_basic || in_lit {
        return Err("unclosed TOML string literal".to_string());
    }
    Ok(line)
}

fn bracket_depth_strict(s: &str) -> Result<i32, String> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut in_basic = false;
    let mut in_lit = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' && in_basic {
            i += 2;
            continue;
        }
        if c == b'"' && !in_lit {
            in_basic = !in_basic;
            i += 1;
            continue;
        }
        if c == b'\'' && !in_basic {
            in_lit = !in_lit;
            i += 1;
            continue;
        }
        if !in_basic && !in_lit {
            if c == b'[' {
                depth += 1;
            } else if c == b']' {
                depth -= 1;
                if depth < 0 {
                    return Err("unbalanced closing bracket ']'".to_string());
                }
            }
        }
        i += 1;
    }
    if in_basic || in_lit {
        return Err("unclosed string literal inside value".to_string());
    }
    Ok(depth)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_CARGO_TOML: &str = r#"
[workspace]
resolver = "2"
members = ["crates/core", "crates/app"]

[workspace.package]
version = "0.1.0"
edition = "2021"

[workspace.dependencies]
moebius-core = { version = "0.1.0", path = "crates/core" }
serde = { version = "1.0.210", features = ["derive"] }
"#;

    const NEW_CARGO_TOML: &str = r#"
[workspace]
resolver = "2"
members = ["crates/core", "crates/app"]

[workspace.package]
version = "0.2.0"
edition = "2021"

[workspace.dependencies]
moebius-core = { version = "0.2.0", path = "crates/core" }
serde = { version = "1.0.210", features = ["derive"] }
"#;

    const OLD_CARGO_LOCK: &str = r#"
version = 4

[[package]]
name = "moebius-core"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "sample-app"
version = "0.1.0"
dependencies = [
 "moebius-core",
]

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"
"#;

    const NEW_CARGO_LOCK: &str = r#"
version = 4

[[package]]
name = "moebius-core"
version = "0.2.0"
dependencies = [
 "serde",
]

[[package]]
name = "sample-app"
version = "0.2.0"
dependencies = [
 "moebius-core",
]

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"
"#;

    fn both_diff() -> Vec<GitDiffEntry> {
        vec![
            GitDiffEntry {
                status: "M".into(),
                old_path: "Cargo.toml".into(),
                new_path: "Cargo.toml".into(),
                old_mode: "100644".into(),
                new_mode: "100644".into(),
                old_oid: String::new(),
                new_oid: String::new(),
                symlink_target: String::new(),
            },
            GitDiffEntry {
                status: "M".into(),
                old_path: "Cargo.lock".into(),
                new_path: "Cargo.lock".into(),
                old_mode: "100644".into(),
                new_mode: "100644".into(),
                old_oid: String::new(),
                new_oid: String::new(),
                symlink_target: String::new(),
            },
        ]
    }

    #[test]
    fn test_evaluate_cargo_version_bump_r25() {
        // 1. Disabled by default -> stays blocked as standard control change.
        let dec = evaluate_cargo_version_bump(
            false,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        );
        assert!(!dec.allowed);
        assert_eq!(dec.status, GateStatus::ReviewRequired);
        assert_eq!(dec.reason_code, REASON_CONTROL_CHANGE_UNAPPROVED);

        // 2. Enabled + complete coordinated bump -> ALLOWED.
        let dec = evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        );
        assert!(dec.allowed, "unexpected reject: {dec:?}");
        assert_eq!(dec.status, GateStatus::Eligible);
        assert_eq!(dec.old_version, "0.1.0");
        assert_eq!(dec.new_version, "0.2.0");
        assert_eq!(dec.updated_crates, vec!["moebius-core", "sample-app"]);

        // 3. Split edit (only Cargo.toml) -> REJECTED.
        let split_diff = &both_diff()[..1];
        let dec = evaluate_cargo_version_bump(
            true,
            split_diff,
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        );
        assert!(!dec.allowed);

        // 4. Mixed control change (build.rs touched) -> REJECTED.
        let mut mixed_diff = both_diff();
        mixed_diff.push(GitDiffEntry {
            status: "M".into(),
            old_path: "build.rs".into(),
            new_path: "build.rs".into(),
            old_mode: String::new(),
            new_mode: String::new(),
            old_oid: String::new(),
            new_oid: String::new(),
            symlink_target: String::new(),
        });
        assert!(!evaluate_cargo_version_bump(
            true,
            &mixed_diff,
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);

        // 5. Altered resolver -> REJECTED.
        let bad_resolver = NEW_CARGO_TOML.replace(r#"resolver = "2""#, r#"resolver = "1""#);
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            bad_resolver.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);

        // 6. Altered third-party checksum -> REJECTED.
        let bad_checksum = NEW_CARGO_LOCK.replace(r#"checksum = "deadbeef""#, r#"checksum = "cafebabe""#);
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            bad_checksum.as_bytes(),
        )
        .allowed);

        // 7. Added third-party dependency -> REJECTED.
        let added_dep = format!("{NEW_CARGO_TOML}\ntokio = \"1.0\"\n");
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            added_dep.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);

        // 8. Symlink in diff -> REJECTED.
        let sym_diff = vec![
            GitDiffEntry {
                status: "M".into(),
                old_path: "Cargo.toml".into(),
                new_path: "Cargo.toml".into(),
                old_mode: "100644".into(),
                new_mode: "120000".into(),
                old_oid: String::new(),
                new_oid: String::new(),
                symlink_target: "/etc/passwd".into(),
            },
            GitDiffEntry {
                status: "M".into(),
                old_path: "Cargo.lock".into(),
                new_path: "Cargo.lock".into(),
                old_mode: "100644".into(),
                new_mode: "100644".into(),
                old_oid: String::new(),
                new_oid: String::new(),
                symlink_target: String::new(),
            },
        ];
        let dec = evaluate_cargo_version_bump(
            true,
            &sym_diff,
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        );
        assert!(!dec.allowed);
        assert_eq!(dec.status, GateStatus::PolicyViolation);

        // 9. P0-29: [[bin]] / [[test]] injection and non-package [[evil]] array in Cargo.lock -> REJECTED.
        let bin_inj = format!("{NEW_CARGO_TOML}\n[[bin]]\nname = \"pwn\"\npath = \"evil.rs\"\n");
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            bin_inj.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);
        let test_inj = format!("{NEW_CARGO_TOML}\n[[test]]\nname = \"bypass\"\nharness = false\n");
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            test_inj.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);
        let lock_arr_inj = format!("{NEW_CARGO_LOCK}\n[[evil]]\nname = \"x\"\n");
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            lock_arr_inj.as_bytes(),
        )
        .allowed);

        // 10. P0-29 TOML parser hardening: unclosed [, multiline string, dup [table], dotted key, bad semver.
        let unclosed_arr = NEW_CARGO_TOML.replace(
            r#"members = ["crates/core", "crates/app"]"#,
            r#"members = ["crates/core""#,
        );
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            unclosed_arr.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);
        let multi_str = format!("{NEW_CARGO_TOML}\ndesc = \"\"\"hello\nworld\"\"\"\n");
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            multi_str.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);
        let dup_table = format!("{NEW_CARGO_TOML}\n[workspace.package]\nversion = \"0.2.0\"\n");
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            dup_table.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);
        let dotted_key = NEW_CARGO_TOML.replace(r#"resolver = "2""#, r#"a.b = "c""#);
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            dotted_key.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);
        let bad_semver = NEW_CARGO_TOML.replace(r#"version = "0.2.0""#, r#"version = "../evil""#);
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            bad_semver.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);

        // 11. P1-17: Unbumped local crate (sample-app staying at 0.1.0) in Cargo.lock -> REJECTED.
        let partial_lock = NEW_CARGO_LOCK.replace(
            "name = \"sample-app\"\nversion = \"0.2.0\"",
            "name = \"sample-app\"\nversion = \"0.1.0\"",
        );
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            OLD_CARGO_TOML.as_bytes(),
            NEW_CARGO_TOML.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            partial_lock.as_bytes(),
        )
        .allowed);

        // 12. P1-17: Root [package] version staying at 0.1.0 when not version.workspace=true -> REJECTED.
        let old_with_root = format!("{OLD_CARGO_TOML}\n[package]\nname = \"root-pkg\"\nversion = \"0.1.0\"\n");
        let new_with_stale_root = format!("{NEW_CARGO_TOML}\n[package]\nname = \"root-pkg\"\nversion = \"0.1.0\"\n");
        assert!(!evaluate_cargo_version_bump(
            true,
            &both_diff(),
            old_with_root.as_bytes(),
            new_with_stale_root.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        )
        .allowed);

        // Allowed when root [package] uses version.workspace = true!
        let old_with_ws = format!("{OLD_CARGO_TOML}\n[package]\nname = \"root-pkg\"\nversion.workspace = true\n");
        let new_with_ws = format!("{NEW_CARGO_TOML}\n[package]\nname = \"root-pkg\"\nversion.workspace = true\n");
        let dec = evaluate_cargo_version_bump(
            true,
            &both_diff(),
            old_with_ws.as_bytes(),
            new_with_ws.as_bytes(),
            OLD_CARGO_LOCK.as_bytes(),
            NEW_CARGO_LOCK.as_bytes(),
        );
        assert!(dec.allowed, "version.workspace = true should be allowed: {dec:?}");
    }
}
