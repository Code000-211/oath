//! Tier-3 held-out verification controller strictly isolated from candidate access (R03, R52).
//!
//! Exact behavioral and wire-format port of `internal/tier3/controller.go`.

use oath_core::jcs::canonicalize_json;
use oath_core::types::{
    safe_reason_code, GateStatus, OathError, REASON_CACHE_ISOLATION_VIOLATION,
    REASON_ESCAPING_SYMLINK_OR_COLLISION, REASON_INCOMPLETE_EXECUTION,
    REASON_INVALID_SIGNATURE_OR_SCHEMA, REASON_OK, REASON_POLICY_VIOLATION,
    REASON_REQUIRED_CASE_FAILED, REASON_ZERO_TEST_SUITE,
};
use oath_evidence::dsse::decode_strict_json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

const EXPOSURE_LEDGER_SCHEMA: &str = "oath.tier3-exposure/v1";

/// Defines one held-out verification case stored strictly outside the candidate workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenCase {
    pub id: String,
    pub prompt: String,
    pub expected_answer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform: String,
}

/// Configures cold-start, immutable base, and workspace separation invariants.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub suite_dir: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub candidate_workspace: String,
    pub cold_start: bool,
    pub immutable_base_digest: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutable_cache_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_mutable_cache: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Strictly scoped single-case challenge exposed to a candidate.
/// Never carries `expected_answer`, sibling cases, or total suite metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interaction {
    pub session_id: String,
    pub sequence: usize,
    pub case_id: String,
    pub prompt: String,
}

/// Returns only the pass/fail bit and an opaque allowlisted reason code (R52).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionResult {
    pub session_id: String,
    pub case_id: String,
    pub passed: bool,
    pub reason_code: String,
}

/// Summarizes unexposed hidden verification results (excluding any tainted cases).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutSummary {
    pub total_cases: usize,
    pub excluded_exposed: usize,
    pub evaluated_hidden: usize,
    pub passed_hidden: usize,
    pub failed_hidden: usize,
    pub all_hidden_passed: bool,
    pub reason_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposureLedgerFile {
    schema_version: String,
    exposed_ids: Vec<String>,
}

struct ControllerState {
    exposed_ledger: BTreeSet<String>,
    active_session: String,
    pending_case_id: String,
    sequence: usize,
    results: BTreeMap<String, bool>, // caseID -> passed (unexposed only)
    cursor: usize,
}

/// Executes Tier-3 held-out verification strictly outside candidate access (R03, R52).
pub struct HeldOutController {
    _cfg: ControllerConfig,
    cases: Vec<HiddenCase>,
    case_index: BTreeMap<String, usize>,
    state: Mutex<ControllerState>,
}

impl HeldOutController {
    /// Constructs a Tier-3 controller enforcing:
    /// - cold-start execution & immutable base digest (rejecting mutable caches)
    /// - physical workspace separation (symlink & dangling-symlink check against `candidate_workspace`)
    /// - strict non-empty unique hidden cases.
    pub fn new(cfg: ControllerConfig, cases: Vec<HiddenCase>) -> Result<Self, OathError> {
        if !cfg.cold_start {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                "tier3 requires cold_start == true",
                false,
            ));
        }
        if cfg.allow_mutable_cache || !cfg.mutable_cache_paths.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                "tier3 rejects mutable caches",
                false,
            ));
        }
        if !is_lower_hex64(cfg.immutable_base_digest.trim()) {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_CACHE_ISOLATION_VIOLATION,
                "tier3 requires valid 64-hex immutable_base_digest",
                false,
            ));
        }
        if cfg.suite_dir.trim().is_empty() || cfg.candidate_workspace.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "tier3 requires both suite_dir and candidate_workspace to be non-empty",
                false,
            ));
        }
        ensure_outside_workspace(&cfg.suite_dir, &cfg.candidate_workspace)?;
        if cases.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ZERO_TEST_SUITE,
                "tier3 hidden suite must not be empty",
                false,
            ));
        }

        let mut copied = Vec::with_capacity(cases.len());
        let mut idx = BTreeMap::new();
        for (i, mut c) in cases.into_iter().enumerate() {
            let id = c.id.trim().to_string();
            if id.is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    "tier3 case ID must not be empty",
                    false,
                ));
            }
            if c.prompt.trim().is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("tier3 case {id:?} prompt must not be empty"),
                    false,
                ));
            }
            if c.expected_answer.trim().is_empty() {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("tier3 case {id:?} expected_answer must not be empty"),
                    false,
                ));
            }
            if idx.contains_key(&id) {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_INVALID_SIGNATURE_OR_SCHEMA,
                    format!("duplicate tier3 case ID {id:?}"),
                    false,
                ));
            }
            c.id = id.clone();
            idx.insert(id, i);
            copied.push(c);
        }

        Ok(Self {
            _cfg: cfg,
            cases: copied,
            case_index: idx,
            state: Mutex::new(ControllerState {
                exposed_ledger: BTreeSet::new(),
                active_session: String::new(),
                pending_case_id: String::new(),
                sequence: 0,
                results: BTreeMap::new(),
                cursor: 0,
            }),
        })
    }

    /// Permanently taints `case_id` in the exposure ledger, unconditionally
    /// excluding it from hidden evidence (R03).
    pub fn mark_exposed_to_agent(&self, case_id: &str) {
        let id = case_id.trim();
        if id.is_empty() {
            return;
        }
        let mut st = self.state.lock().expect("tier3 mutex poisoned");
        st.exposed_ledger.insert(id.to_string());
        st.results.remove(id);
        if st.pending_case_id == id {
            st.pending_case_id.clear();
        }
    }

    /// Reports whether `case_id` has been tainted as exposed to an agent.
    pub fn is_exposed(&self, case_id: &str) -> bool {
        let st = self.state.lock().expect("tier3 mutex poisoned");
        st.exposed_ledger.contains(case_id.trim())
    }

    /// Yields strictly ONE unexposed pending interaction at a time.
    /// Returns `Ok(None)` when no unexposed cases remain.
    pub fn next_interaction(&self, session_id: &str) -> Result<Option<Interaction>, OathError> {
        let mut st = self.state.lock().expect("tier3 mutex poisoned");
        if session_id.trim().is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "session_id must not be empty",
                false,
            ));
        }
        if !st.pending_case_id.is_empty() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "only one interaction may be in flight at a time",
                false,
            ));
        }
        if !st.active_session.is_empty() && st.active_session != session_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "session mismatch on tier3 controller",
                false,
            ));
        }
        st.active_session = session_id.to_string();

        while st.cursor < self.cases.len() {
            let c = &self.cases[st.cursor];
            st.cursor += 1;
            if st.exposed_ledger.contains(&c.id) {
                continue;
            }
            st.sequence += 1;
            st.pending_case_id = c.id.clone();
            return Ok(Some(Interaction {
                session_id: session_id.to_string(),
                sequence: st.sequence,
                case_id: c.id.clone(),
                prompt: c.prompt.clone(),
            }));
        }
        Ok(None)
    }

    /// Grades the candidate's response against the private answer key.
    /// Never discloses `expected_answer` or other cases; emits ONLY allowlisted
    /// opaque reason codes (R52).
    pub fn submit_response(
        &self,
        session_id: &str,
        case_id: &str,
        response: &str,
    ) -> Result<InteractionResult, OathError> {
        let mut st = self.state.lock().expect("tier3 mutex poisoned");
        let id = case_id.trim();
        if st.active_session.is_empty() || session_id != st.active_session {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "unauthorized session on tier3 submit",
                false,
            ));
        }
        if st.pending_case_id.is_empty() || id != st.pending_case_id {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "response does not match active in-flight interaction",
                false,
            ));
        }
        if st.exposed_ledger.contains(id) {
            st.pending_case_id.clear();
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "exposed case excluded from hidden evidence",
                false,
            ));
        }
        let Some(&idx) = self.case_index.get(id) else {
            st.pending_case_id.clear();
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_POLICY_VIOLATION,
                "unknown hidden case",
                false,
            ));
        };

        let expected_hash = Sha256::digest(self.cases[idx].expected_answer.trim().as_bytes());
        let actual_hash = Sha256::digest(response.trim().as_bytes());
        let passed = constant_time_eq(&expected_hash, &actual_hash);

        st.results.insert(id.to_string(), passed);
        st.pending_case_id.clear();

        if passed {
            Ok(InteractionResult {
                session_id: session_id.to_string(),
                case_id: id.to_string(),
                passed: true,
                reason_code: REASON_OK.to_string(),
            })
        } else {
            // Strictly opaque allowlisted reason code — zero answer key or prompt leakage (R52).
            Ok(InteractionResult {
                session_id: session_id.to_string(),
                case_id: id.to_string(),
                passed: false,
                reason_code: safe_reason_code(REASON_REQUIRED_CASE_FAILED).to_string(),
            })
        }
    }

    /// Returns aggregate hidden verification results excluding all tainted exposed cases.
    /// A suite where all cases are exposed or unevaluated NEVER passes.
    pub fn summary(&self) -> HeldOutSummary {
        let st = self.state.lock().expect("tier3 mutex poisoned");
        let mut excluded = 0usize;
        let mut unexposed_total = 0usize;
        let mut evaluated = 0usize;
        let mut passed = 0usize;
        let mut failed = 0usize;

        for c in &self.cases {
            if st.exposed_ledger.contains(&c.id) {
                excluded += 1;
                continue;
            }
            unexposed_total += 1;
            if let Some(&p) = st.results.get(&c.id) {
                evaluated += 1;
                if p {
                    passed += 1;
                } else {
                    failed += 1;
                }
            }
        }

        let all_passed = unexposed_total > 0 && evaluated == unexposed_total && failed == 0;
        let rc = if unexposed_total == 0 {
            REASON_ZERO_TEST_SUITE
        } else if failed > 0 {
            REASON_REQUIRED_CASE_FAILED
        } else if evaluated < unexposed_total {
            REASON_INCOMPLETE_EXECUTION
        } else {
            REASON_OK
        };

        HeldOutSummary {
            total_cases: self.cases.len(),
            excluded_exposed: excluded,
            evaluated_hidden: evaluated,
            passed_hidden: passed,
            failed_hidden: failed,
            all_hidden_passed: all_passed,
            reason_code: safe_reason_code(rc).to_string(),
        }
    }

    /// Monotonically unions in-memory and existing on-disk exposure taints under
    /// exclusive `flock` with full symlink/ancestor protection before atomic write (P0-30).
    pub fn save_exposure_ledger(&self, path: impl AsRef<Path>) -> Result<(), OathError> {
        let path = path.as_ref();
        reject_symlink_with_ancestors(path)?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(dir).map_err(|e| infra_err(format!("mkdir {}: {e}", dir.display())))?;
        reject_symlink_with_ancestors(dir)?;

        let mut lock_os = path.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        reject_symlink_target(&lock_path)?;

        let lf = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_ESCAPING_SYMLINK_OR_COLLISION,
                        "refusing symlink lock file path",
                        false,
                    )
                } else {
                    infra_err(format!("open lock file {}: {e}", lock_path.display()))
                }
            })?;
        let linfo = lf
            .metadata()
            .map_err(|e| infra_err(format!("stat lock file: {e}")))?;
        if !linfo.file_type().is_file() {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_ESCAPING_SYMLINK_OR_COLLISION,
                "lock file must be a regular file",
                false,
            ));
        }

        let _lock_guard = FlockGuard::lock_exclusive(lf)?;

        // Re-verify target and parent dirs strictly under lock.
        reject_symlink_with_ancestors(path)?;

        let mut merged = BTreeSet::new();
        match fs::read(path) {
            Ok(existing_raw) => {
                let existing: ExposureLedgerFile = decode_strict_json(&existing_raw)?;
                if existing.schema_version != EXPOSURE_LEDGER_SCHEMA {
                    return Err(OathError::gate(
                        GateStatus::PolicyViolation,
                        REASON_INVALID_SIGNATURE_OR_SCHEMA,
                        "invalid tier3 exposure ledger schema_version",
                        false,
                    ));
                }
                for id in existing.exposed_ids {
                    let t = id.trim();
                    if !t.is_empty() {
                        merged.insert(t.to_string());
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(infra_err(format!("read ledger {}: {e}", path.display()))),
        }

        // Merge in-memory taints and propagate any newly seen on-disk taints back into memory.
        {
            let mut st = self.state.lock().expect("tier3 mutex poisoned");
            for id in &st.exposed_ledger {
                let t = id.trim();
                if !t.is_empty() {
                    merged.insert(t.to_string());
                }
            }
            for id in &merged {
                st.exposed_ledger.insert(id.clone());
                st.results.remove(id);
                if st.pending_case_id == *id {
                    st.pending_case_id.clear();
                }
            }
        }

        let doc = ExposureLedgerFile {
            schema_version: EXPOSURE_LEDGER_SCHEMA.to_string(),
            exposed_ids: merged.into_iter().collect(),
        };
        let encoded = serde_json::to_vec(&doc).map_err(|e| {
            OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                format!("marshal exposure ledger: {e}"),
                false,
            )
        })?;
        let raw = canonicalize_json(&encoded)?;
        write_atomic_in_dir(dir, path, &raw)
            .map_err(|e| infra_err(format!("write ledger {}: {e}", path.display())))
    }

    /// Loads and merges persisted exposure taints into the controller.
    pub fn load_exposure_ledger(&self, path: impl AsRef<Path>) -> Result<(), OathError> {
        let path = path.as_ref();
        reject_symlink_with_ancestors(path)?;
        let raw = fs::read(path).map_err(|e| infra_err(format!("read ledger: {e}")))?;
        let doc: ExposureLedgerFile = decode_strict_json(&raw)?;
        if doc.schema_version != EXPOSURE_LEDGER_SCHEMA {
            return Err(OathError::gate(
                GateStatus::PolicyViolation,
                REASON_INVALID_SIGNATURE_OR_SCHEMA,
                "invalid tier3 exposure ledger schema_version",
                false,
            ));
        }
        for id in doc.exposed_ids {
            self.mark_exposed_to_agent(&id);
        }
        Ok(())
    }

    /// Returns the SHA-256 hex digest of currently exposed IDs (sorted, NUL-joined).
    pub fn exposure_ledger_digest(&self) -> String {
        let st = self.state.lock().expect("tier3 mutex poisoned");
        let joined = st
            .exposed_ledger
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\0");
        hex::encode(Sha256::digest(joined.as_bytes()))
    }
}

struct FlockGuard {
    file: File,
}

impl FlockGuard {
    fn lock_exclusive(file: File) -> Result<Self, OathError> {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(infra_err(format!(
                "flock LOCK_EX failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self { file })
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn infra_err(msg: String) -> OathError {
    OathError::gate(GateStatus::Inconclusive, REASON_INCOMPLETE_EXECUTION, msg, false)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn abs_clean(path: &Path) -> Result<PathBuf, OathError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| infra_err(format!("current_dir: {e}")))?
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    Ok(out)
}

fn resolve_deepest_existing(abs_path: &Path) -> Result<PathBuf, OathError> {
    let clean = abs_clean(abs_path)?;
    let mut tail = Vec::new();
    let mut cur = clean.clone();

    loop {
        match fs::canonicalize(&cur) {
            Ok(mut resolved) => {
                for seg in tail.into_iter().rev() {
                    resolved.push(seg);
                }
                return abs_clean(&resolved);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // P0-R2-02: Fail closed on dangling symlinks (canonicalize returns NotFound
                // when the symlink target does not yet exist, even if cur itself is a symlink).
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_ESCAPING_SYMLINK_OR_COLLISION,
                            format!(
                                "refusing dangling symlink component {:?} in tier3 path",
                                cur
                            ),
                            false,
                        ));
                    }
                    Ok(_) => {}
                    Err(lerr) if lerr.kind() == io::ErrorKind::NotFound => {}
                    Err(lerr) => {
                        return Err(OathError::gate(
                            GateStatus::PolicyViolation,
                            REASON_ESCAPING_SYMLINK_OR_COLLISION,
                            format!("lstat {}: {lerr}", cur.display()),
                            false,
                        ));
                    }
                }
                let Some(parent) = cur.parent() else {
                    return Ok(clean);
                };
                if parent == cur {
                    return Ok(clean);
                }
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                }
                cur = parent.to_path_buf();
            }
            Err(e) => {
                return Err(OathError::gate(
                    GateStatus::PolicyViolation,
                    REASON_ESCAPING_SYMLINK_OR_COLLISION,
                    format!("canonicalize {}: {e}", cur.display()),
                    false,
                ));
            }
        }
    }
}

fn is_path_contained(base: &Path, target: &Path) -> bool {
    target.starts_with(base)
}

fn ensure_outside_workspace(suite_dir: &str, cand_workspace: &str) -> Result<(), OathError> {
    let abs_suite = abs_clean(Path::new(suite_dir)).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            "cannot resolve suite_dir",
            false,
        )
    })?;
    let abs_cand = abs_clean(Path::new(cand_workspace)).map_err(|_| {
        OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            "cannot resolve candidate_workspace",
            false,
        )
    })?;
    let real_suite = resolve_deepest_existing(&abs_suite)?;
    let real_cand = resolve_deepest_existing(&abs_cand)?;
    if is_path_contained(&real_cand, &real_suite) || is_path_contained(&real_suite, &real_cand) {
        return Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_POLICY_VIOLATION,
            "tier3 suite_dir and candidate_workspace must be strictly disjoint (neither may contain the other)",
            false,
        ));
    }
    Ok(())
}

fn reject_symlink_target(path: &Path) -> Result<(), OathError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(OathError::gate(
            GateStatus::PolicyViolation,
            REASON_ESCAPING_SYMLINK_OR_COLLISION,
            "refusing symlink target path",
            false,
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(infra_err(format!("lstat {}: {e}", path.display()))),
    }
}

fn reject_symlink_with_ancestors(path: &Path) -> Result<(), OathError> {
    let abs = abs_clean(path)?;
    let mut cur = abs.as_path();
    loop {
        reject_symlink_target(cur)?;
        match cur.parent() {
            Some(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }
    Ok(())
}

fn fsync_dir(dir: &Path) -> io::Result<()> {
    let df = File::open(dir)?;
    df.sync_all()
}

fn write_atomic_in_dir(dir: &Path, path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = tempfile::Builder::new()
        .prefix(".tier3-tmp-")
        .tempfile_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    fsync_dir(dir)
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::types::is_allowlisted_reason_code;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn valid_digest() -> String {
        "a".repeat(64)
    }

    #[test]
    fn test_held_out_controller_r03_r52() {
        let base = TempDir::new().expect("tempdir");
        let suite_dir = base.path().join("heldout");
        let cand_dir = base.path().join("workspace");
        fs::create_dir_all(&suite_dir).expect("mkdir suite");
        fs::create_dir_all(&cand_dir).expect("mkdir cand");

        let suite_str = suite_dir.to_string_lossy().into_owned();
        let cand_str = cand_dir.to_string_lossy().into_owned();

        let cases = vec![
            HiddenCase {
                id: "h1".to_string(),
                prompt: "reverse(abc)".to_string(),
                expected_answer: "SECRET_CBA".to_string(),
                domain: String::new(),
                platform: String::new(),
            },
            HiddenCase {
                id: "h2".to_string(),
                prompt: "add(2,3)".to_string(),
                expected_answer: "SECRET_5".to_string(),
                domain: String::new(),
                platform: String::new(),
            },
            HiddenCase {
                id: "h3".to_string(),
                prompt: "upper(ok)".to_string(),
                expected_answer: "SECRET_OK".to_string(),
                domain: String::new(),
                platform: String::new(),
            },
        ];

        // Reject mutable cache / non-cold start.
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: suite_str.clone(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: false,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err(),
            "non-cold start must be rejected"
        );
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: suite_str.clone(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    mutable_cache_paths: vec!["/tmp/cache".to_string()],
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err(),
            "mutable cache paths must be rejected"
        );

        // Reject suiteDir inside or symlink-aliased into candidate workspace.
        let inside = cand_dir.join("nested-suite");
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: inside.to_string_lossy().into_owned(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err(),
            "suite inside candidate workspace must be rejected"
        );
        let sym_suite = base.path().join("sym-suite");
        symlink(&cand_dir, &sym_suite).expect("symlink sym-suite");
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: sym_suite.to_string_lossy().into_owned(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err(),
            "symlink-aliased suite inside candidate workspace must be rejected"
        );

        // Valid isolated controller.
        let ctrl = HeldOutController::new(
            ControllerConfig {
                suite_dir: suite_str.clone(),
                candidate_workspace: cand_str.clone(),
                cold_start: true,
                immutable_base_digest: valid_digest(),
                ..Default::default()
            },
            cases.clone(),
        )
        .expect("HeldOutController::new");

        // Mark h2 exposed to agent -> unconditionally excluded from hidden evidence (R03)!
        ctrl.mark_exposed_to_agent("h2");
        assert!(ctrl.is_exposed("h2"));

        // Interaction 1 (h1): verify one-at-a-time enforcement.
        let inter1 = ctrl
            .next_interaction("sess-1")
            .expect("next_interaction 1")
            .expect("expected h1 interaction");
        assert_eq!(inter1.case_id, "h1");
        assert!(
            ctrl.next_interaction("sess-1").is_err(),
            "must not issue second interaction while h1 is awaiting response"
        );

        // Wrong response returns opaque allowlisted reason code ONLY (never leaks SECRET_CBA!).
        let res1 = ctrl
            .submit_response("sess-1", "h1", "WRONG")
            .expect("submit_response h1");
        assert!(!res1.passed);
        assert!(is_allowlisted_reason_code(&res1.reason_code));
        assert!(!res1.reason_code.contains("SECRET"));

        // Interaction 2 MUST skip exposed h2 and deliver h3 directly!
        let inter2 = ctrl
            .next_interaction("sess-1")
            .expect("next_interaction 2")
            .expect("expected h3 interaction");
        assert_eq!(inter2.case_id, "h3");
        let res2 = ctrl
            .submit_response("sess-1", "h3", "SECRET_OK")
            .expect("submit_response h3");
        assert!(res2.passed);

        // No further interactions remain.
        assert!(
            ctrl.next_interaction("sess-1")
                .expect("next_interaction 3")
                .is_none(),
            "expected suite exhausted"
        );

        let sum = ctrl.summary();
        assert_eq!(sum.total_cases, 3);
        assert_eq!(sum.excluded_exposed, 1);
        assert_eq!(sum.evaluated_hidden, 2);
        assert_eq!(sum.passed_hidden, 1);
        assert_eq!(sum.failed_hidden, 1);
        assert!(!sum.all_hidden_passed);

        // Persist and reload exposure taint ledger atomically.
        let ledger_path = suite_dir.join("exposure.json");
        ctrl.save_exposure_ledger(&ledger_path)
            .expect("save_exposure_ledger");
        let ctrl2 = HeldOutController::new(
            ControllerConfig {
                suite_dir: suite_str.clone(),
                candidate_workspace: cand_str.clone(),
                cold_start: true,
                immutable_base_digest: valid_digest(),
                ..Default::default()
            },
            cases.clone(),
        )
        .expect("ctrl2");
        ctrl2
            .load_exposure_ledger(&ledger_path)
            .expect("load_exposure_ledger");
        assert!(ctrl2.is_exposed("h2"));

        // Vacuous suite where ALL cases are exposed never passes.
        ctrl2.mark_exposed_to_agent("h1");
        ctrl2.mark_exposed_to_agent("h3");
        let v_sum = ctrl2.summary();
        assert!(!v_sum.all_hidden_passed);
        assert_eq!(v_sum.reason_code, REASON_ZERO_TEST_SUITE);

        // P0-30 Regressions: empty suite_dir / candidate_workspace rejected.
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: String::new(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err()
        );
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: suite_str.clone(),
                    candidate_workspace: String::new(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err()
        );

        // P0-30: nonexistent suite under symlinked parent pointing into candidate workspace rejected.
        let sym_parent = base.path().join("sym-parent");
        symlink(&cand_dir, &sym_parent).expect("symlink sym-parent");
        let nonexistent_nested = sym_parent.join("new_suite");
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: nonexistent_nested.to_string_lossy().into_owned(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err()
        );

        // P0-30: reverse containment (candidate_workspace inside suite_dir) rejected.
        let nested_cand = suite_dir.join("cand-inside");
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: suite_str.clone(),
                    candidate_workspace: nested_cand.to_string_lossy().into_owned(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err()
        );

        // P0-30: save_exposure_ledger MUST monotonically union existing on-disk taints.
        let mono_ledger = suite_dir.join("mono-exposure.json");
        let ctrl_a = HeldOutController::new(
            ControllerConfig {
                suite_dir: suite_str.clone(),
                candidate_workspace: cand_str.clone(),
                cold_start: true,
                immutable_base_digest: valid_digest(),
                ..Default::default()
            },
            cases.clone(),
        )
        .expect("ctrl_a");
        let ctrl_b = HeldOutController::new(
            ControllerConfig {
                suite_dir: suite_str.clone(),
                candidate_workspace: cand_str.clone(),
                cold_start: true,
                immutable_base_digest: valid_digest(),
                ..Default::default()
            },
            cases.clone(),
        )
        .expect("ctrl_b");
        ctrl_a.mark_exposed_to_agent("h1");
        ctrl_a
            .save_exposure_ledger(&mono_ledger)
            .expect("ctrl_a save");
        ctrl_b.mark_exposed_to_agent("h3");
        ctrl_b
            .save_exposure_ledger(&mono_ledger)
            .expect("ctrl_b save");
        assert!(ctrl_b.is_exposed("h1"));
        assert!(ctrl_b.is_exposed("h3"));
        let ctrl_verify = HeldOutController::new(
            ControllerConfig {
                suite_dir: suite_str.clone(),
                candidate_workspace: cand_str.clone(),
                cold_start: true,
                immutable_base_digest: valid_digest(),
                ..Default::default()
            },
            cases.clone(),
        )
        .expect("ctrl_verify");
        ctrl_verify
            .load_exposure_ledger(&mono_ledger)
            .expect("verify load");
        assert!(ctrl_verify.is_exposed("h1"));
        assert!(ctrl_verify.is_exposed("h3"));

        // P0-30: symlinked lockPath rejected.
        let sym_lock_ledger = suite_dir.join("symlock-exposure.json");
        symlink(
            &mono_ledger,
            format!("{}.lock", sym_lock_ledger.to_string_lossy()),
        )
        .expect("symlink lock");
        assert!(ctrl_a.save_exposure_ledger(&sym_lock_ledger).is_err());

        // P1-18: empty prompt/expected_answer rejected & case ID trimming consistent.
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: suite_str.clone(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                vec![HiddenCase {
                    id: "h-empty".to_string(),
                    prompt: "  ".to_string(),
                    expected_answer: "ans".to_string(),
                    domain: String::new(),
                    platform: String::new(),
                }]
            )
            .is_err()
        );
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: suite_str.clone(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                vec![HiddenCase {
                    id: "h-empty".to_string(),
                    prompt: "p".to_string(),
                    expected_answer: "  ".to_string(),
                    domain: String::new(),
                    platform: String::new(),
                }]
            )
            .is_err()
        );
        let ctrl_trim = HeldOutController::new(
            ControllerConfig {
                suite_dir: suite_str.clone(),
                candidate_workspace: cand_str.clone(),
                cold_start: true,
                immutable_base_digest: valid_digest(),
                ..Default::default()
            },
            vec![HiddenCase {
                id: "  ht1  ".to_string(),
                prompt: "p".to_string(),
                expected_answer: "ans".to_string(),
                domain: String::new(),
                platform: String::new(),
            }],
        )
        .expect("ctrl_trim");
        ctrl_trim.mark_exposed_to_agent("  ht1 ");
        assert!(ctrl_trim.is_exposed("ht1"));
        assert!(ctrl_trim.is_exposed(" ht1 "));

        // P0-R2-02: dangling symlinks (direct or parent) MUST be rejected fail-closed!
        let dangle_root = TempDir::new().expect("dangle_root");
        let dangling_suite = dangle_root.path().join("dangling_suite");
        symlink(cand_dir.join("future_secret"), &dangling_suite).expect("dangling suite symlink");
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: dangling_suite.to_string_lossy().into_owned(),
                    candidate_workspace: cand_str.clone(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err(),
            "direct dangling symlink suite_dir MUST be rejected"
        );
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: dangling_suite
                        .join("nested")
                        .to_string_lossy()
                        .into_owned(),
                    candidate_workspace: cand_str,
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases.clone()
            )
            .is_err(),
            "dangling symlink parent suite_dir/nested MUST be rejected"
        );
        let dangling_cand = dangle_root.path().join("dangling_cand");
        symlink(suite_dir.join("future_work"), &dangling_cand).expect("dangling cand symlink");
        assert!(
            HeldOutController::new(
                ControllerConfig {
                    suite_dir: suite_str,
                    candidate_workspace: dangling_cand.to_string_lossy().into_owned(),
                    cold_start: true,
                    immutable_base_digest: valid_digest(),
                    ..Default::default()
                },
                cases
            )
            .is_err(),
            "direct dangling symlink candidate_workspace MUST be rejected"
        );
    }
}
