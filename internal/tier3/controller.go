package tier3

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

// HiddenCase defines one held-out verification case stored strictly outside the candidate workspace.
type HiddenCase struct {
	ID             string `json:"id"`
	Prompt         string `json:"prompt"`
	ExpectedAnswer string `json:"expected_answer"`
	Domain         string `json:"domain,omitempty"`
	Platform       string `json:"platform,omitempty"`
}

// ControllerConfig configures cold-start, immutable base, and workspace separation invariants.
type ControllerConfig struct {
	SuiteDir            string   `json:"suite_dir,omitempty"`
	CandidateWorkspace  string   `json:"candidate_workspace,omitempty"`
	ColdStart           bool     `json:"cold_start"`
	ImmutableBaseDigest string   `json:"immutable_base_digest"`
	MutableCachePaths   []string `json:"mutable_cache_paths,omitempty"`
	AllowMutableCache   bool     `json:"allow_mutable_cache,omitempty"`
}

// Interaction is the strictly scoped single-case challenge exposed to a candidate.
// It NEVER carries ExpectedAnswer, sibling cases, or total suite metadata.
type Interaction struct {
	SessionID string `json:"session_id"`
	Sequence  int    `json:"sequence"`
	CaseID    string `json:"case_id"`
	Prompt    string `json:"prompt"`
}

// InteractionResult returns only the pass/fail bit and an opaque allowlisted reason code (R52).
type InteractionResult struct {
	SessionID  string `json:"session_id"`
	CaseID     string `json:"case_id"`
	Passed     bool   `json:"passed"`
	ReasonCode string `json:"reason_code"`
}

// HeldOutSummary summarizes unexposed hidden verification results (excluding any tainted cases).
type HeldOutSummary struct {
	TotalCases       int    `json:"total_cases"`
	ExcludedExposed  int    `json:"excluded_exposed"`
	EvaluatedHidden  int    `json:"evaluated_hidden"`
	PassedHidden     int    `json:"passed_hidden"`
	FailedHidden     int    `json:"failed_hidden"`
	AllHiddenPassed  bool   `json:"all_hidden_passed"`
	ReasonCode       string `json:"reason_code"`
}

type exposureLedgerFile struct {
	SchemaVersion string   `json:"schema_version"`
	ExposedIDs    []string `json:"exposed_ids"`
}

// HeldOutController executes Tier 3 held-out verification strictly outside candidate access (R03, R52).
type HeldOutController struct {
	mu                  sync.Mutex
	cfg                 ControllerConfig
	cases               []HiddenCase
	caseIndex           map[string]int
	exposedLedger       map[string]bool
	activeSession       string
	pendingCaseID       string
	sequence            int
	results             map[string]bool // caseID -> passed (unexposed only)
	cursor              int
}

// NewHeldOutController constructs a Tier 3 controller enforcing:
//   - cold-start execution & immutable base digest (rejecting mutable caches)
//   - physical workspace separation (EvalSymlinks check against CandidateWorkspace)
//   - strict non-empty unique hidden cases
func NewHeldOutController(cfg ControllerConfig, cases []HiddenCase) (*HeldOutController, error) {
	if !cfg.ColdStart {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, "tier3 requires cold_start == true", false, nil)
	}
	if cfg.AllowMutableCache || len(cfg.MutableCachePaths) > 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, "tier3 rejects mutable caches", false, nil)
	}
	if !isLowerHex64(strings.TrimSpace(cfg.ImmutableBaseDigest)) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonCacheIsolationViolation, "tier3 requires valid 64-hex immutable_base_digest", false, nil)
	}
	if strings.TrimSpace(cfg.SuiteDir) == "" || strings.TrimSpace(cfg.CandidateWorkspace) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "tier3 requires both suite_dir and candidate_workspace to be non-empty", false, nil)
	}
	if err := ensureOutsideWorkspace(cfg.SuiteDir, cfg.CandidateWorkspace); err != nil {
		return nil, err
	}
	if len(cases) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonZeroTestSuite, "tier3 hidden suite must not be empty", false, nil)
	}

	copied := make([]HiddenCase, len(cases))
	idx := make(map[string]int, len(cases))
	for i, c := range cases {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "tier3 case ID must not be empty", false, nil)
		}
		if strings.TrimSpace(c.Prompt) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("tier3 case %q prompt must not be empty", id), false, nil)
		}
		if strings.TrimSpace(c.ExpectedAnswer) == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("tier3 case %q expected_answer must not be empty", id), false, nil)
		}
		if _, dup := idx[id]; dup {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("duplicate tier3 case ID %q", id), false, nil)
		}
		c.ID = id
		copied[i] = c
		idx[id] = i
	}

	return &HeldOutController{
		cfg:           cfg,
		cases:         copied,
		caseIndex:     idx,
		exposedLedger: make(map[string]bool),
		results:       make(map[string]bool),
	}, nil
}

// MarkExposedToAgent permanently taints caseID in the exposure ledger, unconditionally
// excluding it from hidden evidence (R03).
func (h *HeldOutController) MarkExposedToAgent(caseID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	id := strings.TrimSpace(caseID)
	if id == "" {
		return
	}
	h.exposedLedger[id] = true
	delete(h.results, id)
	if h.pendingCaseID == id {
		h.pendingCaseID = ""
	}
}

// IsExposed reports whether caseID has been tainted as exposed to an agent.
func (h *HeldOutController) IsExposed(caseID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exposedLedger[strings.TrimSpace(caseID)]
}

// NextInteraction yields strictly ONE unexposed pending interaction at a time.
// Returns (nil, false, nil) when no unexposed cases remain.
func (h *HeldOutController) NextInteraction(sessionID string) (*Interaction, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if strings.TrimSpace(sessionID) == "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "session_id must not be empty", false, nil)
	}
	if h.pendingCaseID != "" {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "only one interaction may be in flight at a time", false, nil)
	}
	if h.activeSession != "" && h.activeSession != sessionID {
		return nil, false, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "session mismatch on tier3 controller", false, nil)
	}
	h.activeSession = sessionID

	for h.cursor < len(h.cases) {
		c := h.cases[h.cursor]
		h.cursor++
		if h.exposedLedger[c.ID] {
			continue
		}
		h.sequence++
		h.pendingCaseID = c.ID
		return &Interaction{
			SessionID: sessionID,
			Sequence:  h.sequence,
			CaseID:    c.ID,
			Prompt:    c.Prompt,
		}, true, nil
	}
	return nil, false, nil
}

// SubmitResponse grades the candidate's response against the private answer key.
// Never discloses ExpectedAnswer or other cases; emits ONLY allowlisted opaque reason codes (R52).
func (h *HeldOutController) SubmitResponse(sessionID, caseID, response string) (*InteractionResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	id := strings.TrimSpace(caseID)
	if h.activeSession == "" || sessionID != h.activeSession {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "unauthorized session on tier3 submit", false, nil)
	}
	if h.pendingCaseID == "" || id != h.pendingCaseID {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "response does not match active in-flight interaction", false, nil)
	}
	if h.exposedLedger[id] {
		h.pendingCaseID = ""
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "exposed case excluded from hidden evidence", false, nil)
	}

	idx, ok := h.caseIndex[id]
	if !ok {
		h.pendingCaseID = ""
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "unknown hidden case", false, nil)
	}

	c := h.cases[idx]
	expectedHash := sha256.Sum256([]byte(strings.TrimSpace(c.ExpectedAnswer)))
	actualHash := sha256.Sum256([]byte(strings.TrimSpace(response)))
	passed := expectedHash == actualHash

	h.results[id] = passed
	h.pendingCaseID = ""

	if passed {
		return &InteractionResult{
			SessionID:  sessionID,
			CaseID:     id,
			Passed:     true,
			ReasonCode: oath.ReasonOK,
		}, nil
	}
	// Strictly opaque allowlisted reason code — zero answer key or prompt leakage (R52).
	return &InteractionResult{
		SessionID:  sessionID,
		CaseID:     id,
		Passed:     false,
		ReasonCode: oath.SafeReasonCode(oath.ReasonRequiredCaseFailed),
	}, nil
}

// Summary returns aggregate hidden verification results excluding all tainted exposed cases.
// A suite where all cases are exposed or unevaluated NEVER passes.
func (h *HeldOutController) Summary() HeldOutSummary {
	h.mu.Lock()
	defer h.mu.Unlock()

	excluded := 0
	unexposedTotal := 0
	evaluated := 0
	passed := 0
	failed := 0

	for _, c := range h.cases {
		if h.exposedLedger[c.ID] {
			excluded++
			continue
		}
		unexposedTotal++
		if p, ok := h.results[c.ID]; ok {
			evaluated++
			if p {
				passed++
			} else {
				failed++
			}
		}
	}

	allPassed := unexposedTotal > 0 && evaluated == unexposedTotal && failed == 0
	rc := oath.ReasonOK
	switch {
	case unexposedTotal == 0:
		rc = oath.ReasonZeroTestSuite
	case failed > 0:
		rc = oath.ReasonRequiredCaseFailed
	case evaluated < unexposedTotal:
		rc = oath.ReasonIncompleteExecution
	}

	return HeldOutSummary{
		TotalCases:      len(h.cases),
		ExcludedExposed: excluded,
		EvaluatedHidden: evaluated,
		PassedHidden:    passed,
		FailedHidden:    failed,
		AllHiddenPassed: allPassed,
		ReasonCode:      oath.SafeReasonCode(rc),
	}
}

// SaveExposureLedger monotonically unions in-memory and existing on-disk exposure taints
// under exclusive Flock with full symlink/ancestor protection before atomic write (P0-30).
func (h *HeldOutController) SaveExposureLedger(path string) error {
	if err := rejectSymlinkWithAncestors(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := rejectSymlinkWithAncestors(dir); err != nil {
		return err
	}
	lockPath := path + ".lock"
	if err := rejectSymlinkTarget(lockPath); err != nil {
		return err
	}
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "refusing symlink lock file path", false, err)
		}
		return err
	}
	defer lf.Close()
	linfo, err := lf.Stat()
	if err != nil {
		return err
	}
	if !linfo.Mode().IsRegular() {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "lock file must be a regular file", false, nil)
	}
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	// Re-verify target and parent dirs strictly under lock.
	if err := rejectSymlinkWithAncestors(path); err != nil {
		return err
	}

	merged := make(map[string]bool)
	// Read existing on-disk ledger (if present) and union monotonically.
	existingRaw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		var existing exposureLedgerFile
		if err := receipt.DecodeStrictJSON(existingRaw, &existing); err != nil {
			return err
		}
		if existing.SchemaVersion != "oath.tier3-exposure/v1" {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid tier3 exposure ledger schema_version", false, nil)
		}
		for _, id := range existing.ExposedIDs {
			if t := strings.TrimSpace(id); t != "" {
				merged[t] = true
			}
		}
	}

	// Merge in-memory taints and propagate any newly seen on-disk taints back into memory.
	h.mu.Lock()
	for id := range h.exposedLedger {
		if t := strings.TrimSpace(id); t != "" {
			merged[t] = true
		}
	}
	for id := range merged {
		h.exposedLedger[id] = true
		delete(h.results, id)
		if h.pendingCaseID == id {
			h.pendingCaseID = ""
		}
	}
	h.mu.Unlock()

	ids := make([]string, 0, len(merged))
	for id := range merged {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	doc := exposureLedgerFile{
		SchemaVersion: "oath.tier3-exposure/v1",
		ExposedIDs:    ids,
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	raw, err := receipt.CanonicalizeJSON(encoded)
	if err != nil {
		return err
	}
	return writeAtomicInDir(dir, path, raw)
}

// LoadExposureLedger loads and merges persisted exposure taints into the controller.
func (h *HeldOutController) LoadExposureLedger(path string) error {
	if err := rejectSymlinkWithAncestors(path); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var doc exposureLedgerFile
	if err := receipt.DecodeStrictJSON(raw, &doc); err != nil {
		return err
	}
	if doc.SchemaVersion != "oath.tier3-exposure/v1" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid tier3 exposure ledger schema_version", false, nil)
	}
	for _, id := range doc.ExposedIDs {
		h.MarkExposedToAgent(id)
	}
	return nil
}

func resolveDeepestExisting(absPath string) (string, error) {
	clean := filepath.Clean(absPath)
	var tail []string
	cur := clean
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		// P0-R2-02: Fail closed on dangling symlinks (EvalSymlinks returns ErrNotExist
		// when the symlink target does not yet exist, even if cur itself is a symlink).
		if info, lerr := os.Lstat(cur); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision,
				fmt.Sprintf("refusing dangling symlink component %q in tier3 path", cur), false, nil)
		} else if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
			return "", lerr
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isPathContained(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return true // Fail closed on uncomputable relative path.
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && rel != "..")
}

func ensureOutsideWorkspace(suiteDir, candWorkspace string) error {
	absSuite, err := filepath.Abs(suiteDir)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "cannot resolve suite_dir", false, err)
	}
	absCand, err := filepath.Abs(candWorkspace)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "cannot resolve candidate_workspace", false, err)
	}
	realSuite, err := resolveDeepestExisting(absSuite)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "cannot eval symlinks on suite_dir", false, err)
	}
	realCand, err := resolveDeepestExisting(absCand)
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "cannot eval symlinks on candidate_workspace", false, err)
	}
	if isPathContained(realCand, realSuite) || isPathContained(realSuite, realCand) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "tier3 suite_dir and candidate_workspace must be strictly disjoint (neither may contain the other)", false, nil)
	}
	return nil
}

func rejectSymlinkTarget(path string) error {
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonEscapingSymlinkOrCollision, "refusing symlink target path", false, nil)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func rejectSymlinkWithAncestors(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	cur := abs
	for {
		if err := rejectSymlinkTarget(cur); err != nil {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func fsyncDir(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer df.Close()
	return df.Sync()
}

func writeAtomicInDir(dir, path string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".tier3-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return fsyncDir(dir)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ExposureLedgerDigest returns the SHA-256 hex digest of currently exposed IDs.
func (h *HeldOutController) ExposureLedgerDigest() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]string, 0, len(h.exposedLedger))
	for id := range h.exposedLedger {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\x00")))
	return hex.EncodeToString(sum[:])
}
