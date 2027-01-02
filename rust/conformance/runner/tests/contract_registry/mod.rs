#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Deserialize)]
pub struct ScenarioCatalog {
    pub schema_version: String,
    pub spec_source: String,
    pub spec_version: String,
    pub total_scenarios: usize,
    pub core_scenarios: usize,
    pub scenarios: Vec<Scenario>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Scenario {
    pub id: String,
    pub spec_line: usize,
    pub gate: String,
    pub core_required: bool,
    pub scenario: String,
    pub required_observation: String,
    #[serde(default)]
    pub required_subchecks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub kind: String, // "scenario" | "subcheck"
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subcheck: String,
    pub detail: String,
}

#[derive(Debug)]
pub struct ScenarioTracker {
    pub catalog: ScenarioCatalog,
    by_id: BTreeMap<String, Scenario>,
    observations: Mutex<BTreeMap<String, Vec<String>>>,
    subchecks: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
}

static GLOBAL_TRACKER: OnceLock<ScenarioTracker> = OnceLock::new();

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("conformance")
        .parent()
        .expect("rust")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

pub fn scenarios_json_path() -> PathBuf {
    repo_root().join("tests").join("contract").join("scenarios.json")
}

pub fn validate_catalog(cat: &ScenarioCatalog) -> Result<(), String> {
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
        let mut seen = BTreeSet::new();
        for sub in &s.required_subchecks {
            if sub.trim().is_empty() {
                return Err(format!("scenario {} has empty required_subcheck", s.id));
            }
            if !seen.insert(sub.clone()) {
                return Err(format!(
                    "scenario {} has duplicate required_subcheck {:?}",
                    s.id, sub
                ));
            }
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
    Ok(())
}

impl ScenarioTracker {
    pub fn load() -> Self {
        let path = scenarios_json_path();
        let raw = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let catalog: ScenarioCatalog = oath_evidence::decode_strict_json(&raw)
            .unwrap_or_else(|e| panic!("decode {}: {e}", path.display()));
        validate_catalog(&catalog).unwrap_or_else(|e| panic!("invalid scenarios.json: {e}"));
        let mut by_id = BTreeMap::new();
        for s in &catalog.scenarios {
            by_id.insert(s.id.clone(), s.clone());
        }
        Self {
            catalog,
            by_id,
            observations: Mutex::new(BTreeMap::new()),
            subchecks: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn global() -> &'static Self {
        GLOBAL_TRACKER.get_or_init(Self::load)
    }

    /// Record a real executed passing observation for scenario `id` (R01..R64).
    /// Call ONLY after all assertions for that scenario have succeeded (R19).
    pub fn record_scenario(&self, id: &str, observation: &str) {
        assert!(
            self.by_id.contains_key(id),
            "unknown scenario ID {id:?} (not in scenarios.json)"
        );
        assert!(
            !observation.trim().is_empty(),
            "scenario {id} recorded empty observation"
        );
        self.observations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.to_string())
            .or_default()
            .push(observation.to_string());
        append_ledger_if_configured(&LedgerEntry {
            kind: "scenario".to_string(),
            id: id.to_string(),
            subcheck: String::new(),
            detail: observation.to_string(),
        });
    }

    /// Record a real executed passing observation for a declared `required_subcheck`.
    /// Call ONLY after all assertions for that subcheck have succeeded (R19).
    pub fn record_subcheck(&self, id: &str, subcheck: &str, detail: &str) {
        let sc = self
            .by_id
            .get(id)
            .unwrap_or_else(|| panic!("unknown scenario ID {id:?} (not in scenarios.json)"));
        assert!(
            sc.required_subchecks.iter().any(|s| s == subcheck),
            "scenario {id} subcheck {subcheck:?} is not declared in scenarios.json required_subchecks={:?}",
            sc.required_subchecks
        );
        assert!(
            !detail.trim().is_empty(),
            "scenario {id} subcheck {subcheck:?} recorded empty detail"
        );
        self.subchecks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.to_string())
            .or_default()
            .insert(subcheck.to_string(), detail.to_string());
        append_ledger_if_configured(&LedgerEntry {
            kind: "subcheck".to_string(),
            id: id.to_string(),
            subcheck: subcheck.to_string(),
            detail: detail.to_string(),
        });
    }

    /// Verify completeness of a ledger file containing observations across all integration binaries.
    pub fn verify_ledger_completeness(ledger_path: &Path) -> Result<CompletenessSummary, String> {
        let tr = Self::load();
        let raw = std::fs::read_to_string(ledger_path)
            .map_err(|e| format!("read ledger {}: {e}", ledger_path.display()))?;
        let mut obs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut subs: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (line_no, line) in raw.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let entry: LedgerEntry = serde_json::from_str(trimmed)
                .map_err(|e| format!("parse ledger line {}: {e}", line_no + 1))?;
            match entry.kind.as_str() {
                "scenario" => {
                    obs.entry(entry.id).or_default().push(entry.detail);
                }
                "subcheck" => {
                    subs.entry(entry.id)
                        .or_default()
                        .insert(entry.subcheck, entry.detail);
                }
                other => return Err(format!("unknown ledger entry kind {other:?}")),
            }
        }
        evaluate_completeness(&tr.catalog, &obs, &subs)
    }
}

#[derive(Debug, Clone)]
pub struct CompletenessSummary {
    pub executed_total: usize,
    pub total: usize,
    pub executed_core: usize,
    pub core_total: usize,
    pub passed_subchecks: usize,
    pub total_subchecks: usize,
}

fn evaluate_completeness(
    catalog: &ScenarioCatalog,
    obs: &BTreeMap<String, Vec<String>>,
    subs: &BTreeMap<String, BTreeMap<String, String>>,
) -> Result<CompletenessSummary, String> {
    let mut missing = Vec::new();
    let mut missing_subs = Vec::new();
    let mut executed = 0usize;
    let mut core_executed = 0usize;
    let mut core_total = 0usize;
    let mut total_subchecks = 0usize;
    let mut passed_subchecks = 0usize;
    let total = catalog.scenarios.len();

    for s in &catalog.scenarios {
        if s.core_required {
            core_total += 1;
        }
        total_subchecks += s.required_subchecks.len();
        if obs.get(&s.id).is_none_or(Vec::is_empty) {
            missing.push(s.id.clone());
            continue;
        }
        let mut all_sub_ok = true;
        for sub in &s.required_subchecks {
            let ok = subs
                .get(&s.id)
                .and_then(|m| m.get(sub))
                .is_some_and(|v| !v.is_empty());
            if ok {
                passed_subchecks += 1;
            } else {
                missing_subs.push(format!("{}.{}", s.id, sub));
                all_sub_ok = false;
            }
        }
        if !all_sub_ok {
            continue;
        }
        executed += 1;
        if s.core_required {
            core_executed += 1;
        }
    }

    if !missing.is_empty() || !missing_subs.is_empty() || executed != total {
        return Err(format!(
            "R19 FULL CONTRACT COMPLETENESS FAILED: executed={executed}/{total} ({core_executed}/{core_total} Core), subchecks={passed_subchecks}/{total_subchecks}\n  missing: {missing:?}\n  missing_subchecks: {missing_subs:?}"
        ));
    }

    Ok(CompletenessSummary {
        executed_total: executed,
        total,
        executed_core: core_executed,
        core_total,
        passed_subchecks,
        total_subchecks,
    })
}

fn append_ledger_if_configured(entry: &LedgerEntry) {
    let Ok(path) = std::env::var("OATH_CONTRACT_LEDGER") else {
        return;
    };
    if path.trim().is_empty() {
        return;
    }
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open OATH_CONTRACT_LEDGER {path:?}: {e}"));
    file.lock().expect("lock OATH_CONTRACT_LEDGER");
    let mut line = serde_json::to_vec(entry).expect("serialize ledger entry");
    line.push(b'\n');
    let mut w = &file;
    w.write_all(&line).expect("write OATH_CONTRACT_LEDGER");
    let _ = w.flush();
    let _ = file.unlock();
}

pub fn record_scenario(id: &str, observation: &str) {
    ScenarioTracker::global().record_scenario(id, observation);
}

pub fn record_subcheck(id: &str, subcheck: &str, detail: &str) {
    ScenarioTracker::global().record_subcheck(id, subcheck, detail);
}
