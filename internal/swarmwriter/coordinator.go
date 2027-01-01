// Package swarmwriter implements Mode C coordinated multi-slice publication
// with real Git commit pins, 3-identity fencing (repo_generation, swarm_epoch,
// collect_id), serialized abort/finalize through one trusted writer lock,
// crash recovery from published transition history, strict pin-release hygiene,
// and physically isolated witness writes (R63, SPEC §8).
package swarmwriter

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

const (
	// SchemaVersionSwarmState identifies persisted Mode C coordinator state.
	SchemaVersionSwarmState = "oath.swarm-state/v1"
	// SwarmRefPrefix is the Git ref namespace protecting swarm base and slice commits from GC.
	SwarmRefPrefix = "refs/oath/swarms/"
	maxStateBytes  = 16 * 1024 * 1024
)

// AllowedAdmissionRoles defines the authorized signer roles for Mode C admission receipts.
var AllowedAdmissionRoles = []string{"publisher", "maintainer", "owner", "security"}

// CoordinatorConfig configures a Mode C Coordinator with trust anchors for
// DSSE-signed AdmissionReceipt verification.
type CoordinatorConfig struct {
	RepoRoot         string
	StatePath        string
	WitnessPath      string
	AllowedSigners   []oath.SignerIdentity
	ActiveTrustEpoch oath.Counter
}

// SwarmStatus enumerates lifecycle states of a coordinated multi-slice swarm.
type SwarmStatus string

const (
	SwarmActive     SwarmStatus = "active"
	SwarmPaused     SwarmStatus = "paused"
	SwarmCollecting SwarmStatus = "collecting"
	SwarmFinalized  SwarmStatus = "finalized"
	SwarmAborted    SwarmStatus = "aborted"
)

// PinRecord tracks one real Git ref pin protecting commits from GC.
type PinRecord struct {
	RefName   string    `json:"ref_name"`
	CommitOID string    `json:"commit_oid"`
	Role      string    `json:"role"` // "base" or "slice"
	Peer      string    `json:"peer,omitempty"`
	Released  bool      `json:"released,omitempty"`
	PinnedAt  time.Time `json:"pinned_at"`
}

// SliceRecord tracks an accepted peer slice commit inside a swarm.
type SliceRecord struct {
	Peer           string       `json:"peer"`
	CommitOID      string       `json:"commit_oid"`
	RefName        string       `json:"ref_name"`
	RepoGeneration oath.Counter `json:"repo_generation"`
	SwarmEpoch     oath.Counter `json:"swarm_epoch"`
	SubmittedAt    time.Time    `json:"submitted_at"`
}

// SwarmRecord captures the durable state of a single coordinated swarm.
type SwarmRecord struct {
	SwarmID               string                 `json:"swarm_id"`
	Owner                 string                 `json:"owner"`
	BaseCommit            string                 `json:"base_commit"`
	BaseRef               string                 `json:"base_ref"`
	RepoGeneration        oath.Counter           `json:"repo_generation"`
	SwarmEpoch            oath.Counter           `json:"swarm_epoch"`
	Status                SwarmStatus            `json:"status"`
	ActiveCollectID       string                 `json:"active_collect_id,omitempty"`
	InvalidatedCollectIDs []string               `json:"invalidated_collect_ids,omitempty"`
	Slices                map[string]SliceRecord `json:"slices,omitempty"`
	Pins                  map[string]PinRecord   `json:"pins,omitempty"`
	PinExpiresAt          *time.Time             `json:"pin_expires_at,omitempty"`
	AbortReason           string                 `json:"abort_reason,omitempty"`
	PublishedCollectID    string                 `json:"published_collect_id,omitempty"`
	CreatedAt             time.Time              `json:"created_at"`
	UpdatedAt             time.Time              `json:"updated_at"`
}

// PublishedAdmissionRecord durably records a published transition together with
// its fencing collect_id so finalization is idempotent and crash-recoverable.
type PublishedAdmissionRecord struct {
	TransitionSeq   oath.Counter          `json:"transition_seq"`
	SwarmID         string                `json:"swarm_id"`
	TargetRef       string                `json:"target_ref"`
	BaseCommit      string                `json:"base_commit"`
	CandidateCommit string                `json:"candidate_commit"`
	CandidateTree   string                `json:"candidate_tree"`
	RepoGeneration  oath.Counter          `json:"repo_generation"`
	SwarmEpoch      oath.Counter          `json:"swarm_epoch"`
	CollectID       string                `json:"collect_id"`
	ReceiptDigest   string                `json:"receipt_digest"`
	Receipt         oath.AdmissionReceipt `json:"receipt"`
	State           string                `json:"state"` // "pending_ref_update" | "published"
	PublishedAt     time.Time             `json:"published_at"`
}

// FinalizeRequest supplies all inputs required to finalize a collecting swarm.
// Raw unsigned receipts are NOT accepted; ReceiptEnvelope must carry a valid
// DSSE-signed oath.AdmissionReceipt verified under oath-admission-v1.
type FinalizeRequest struct {
	SwarmID               string
	TargetRef             string
	ExpectedGen           oath.Counter
	ExpectedEpoch         oath.Counter
	CollectID             string
	ReceiptEnvelope       *oath.DSSEEnvelope
	ExpectedReceiptDigest string
	PinExpiresAt          *time.Time
	Now                   time.Time
}

// RecoveryReport summarizes derived swarm state recovered from published history.
type RecoveryReport struct {
	TargetRef        string   `json:"target_ref"`
	LiveTargetCommit string   `json:"live_target_commit"`
	RecoveredSwarms  []string `json:"recovered_swarms,omitempty"`
	VerifiedRecords  int      `json:"verified_records"`
}

// GCProtectionReport summarizes reachability verification of pinned commits and
// retained admission/audit records.
type GCProtectionReport struct {
	SwarmID           string   `json:"swarm_id"`
	ReachablePins     []string `json:"reachable_pins"`
	MissingPins       []string `json:"missing_pins,omitempty"`
	RetainedReceipts  int      `json:"retained_receipts"`
	RetainedAuditRefs int      `json:"retained_audit_refs"`
}

type persistedSwarmState struct {
	SchemaVersion    string                              `json:"schema_version"`
	RepoGeneration   oath.Counter                        `json:"repo_generation"`
	NextSeq          oath.Counter                        `json:"next_seq"`
	Swarms           map[string]*SwarmRecord             `json:"swarms"`
	PublishedByKey   map[string]PublishedAdmissionRecord `json:"published_by_collect_id"`
	Bindings         map[string]string                   `json:"bindings_by_key,omitempty"`
	ConsumedWaivers  map[string]bool                     `json:"consumed_waivers,omitempty"`
	RetainedAuditIDs []string                            `json:"retained_audit_ids,omitempty"`
}

// Coordinator implements the single trusted Mode C writer with strictly
// isolated witness storage. Witness writes NEVER acquire pubMu or stateLockPath.
type Coordinator struct {
	repoRoot         string
	gitBin           string
	pathEnv          string
	git              *gitplumb.Client
	statePath        string
	stateLockPath    string
	allowedSigners   []oath.SignerIdentity
	activeTrustEpoch oath.Counter

	// Publication mutex — serializes Create/Submit/Pause/Resume/Prepare/Abort/Finalize/ReleasePin.
	// Witness writes MUST NEVER acquire pubMu.
	pubMu sync.Mutex

	// Separate witness store guarded by its own independent mutex and flock.
	witness *WitnessStore
}

// NewCoordinator constructs a Coordinator bound to repoRoot, durable statePath,
// and a physically separate witnessPath with no preconfigured allowed signers.
// Finalize fails closed until SetTrustConfig is called or NewCoordinatorWithConfig is used.
func NewCoordinator(repoRoot, statePath, witnessPath string) (*Coordinator, error) {
	return NewCoordinatorWithConfig(CoordinatorConfig{
		RepoRoot:    repoRoot,
		StatePath:   statePath,
		WitnessPath: witnessPath,
	})
}

// NewCoordinatorWithConfig constructs a Coordinator with role-scoped allowed signers
// and active trust epoch for mandatory DSSE AdmissionReceipt verification.
func NewCoordinatorWithConfig(cfg CoordinatorConfig) (*Coordinator, error) {
	if strings.TrimSpace(cfg.RepoRoot) == "" {
		return nil, errors.New("swarmwriter: repoRoot must not be empty")
	}
	if strings.TrimSpace(cfg.StatePath) == "" {
		return nil, errors.New("swarmwriter: statePath must not be empty")
	}
	if strings.TrimSpace(cfg.WitnessPath) == "" {
		return nil, errors.New("swarmwriter: witnessPath must not be empty")
	}
	absState, err := filepath.Abs(cfg.StatePath)
	if err != nil {
		return nil, err
	}
	absWitness, err := filepath.Abs(cfg.WitnessPath)
	if err != nil {
		return nil, err
	}
	if err := rejectDirectSymlink(absState, "statePath"); err != nil {
		return nil, err
	}
	if err := rejectDirectSymlink(absWitness, "witnessPath"); err != nil {
		return nil, err
	}
	if err := rejectDirectSymlink(absState+".lock", "stateLockPath"); err != nil {
		return nil, err
	}
	if err := rejectDirectSymlink(absWitness+".lock", "witnessLockPath"); err != nil {
		return nil, err
	}
	realState, err := resolvePathWithSymlinks(absState)
	if err != nil {
		return nil, err
	}
	realWitness, err := resolvePathWithSymlinks(absWitness)
	if err != nil {
		return nil, err
	}
	realStateLock, err := resolvePathWithSymlinks(absState + ".lock")
	if err != nil {
		return nil, err
	}
	realWitnessLock, err := resolvePathWithSymlinks(absWitness + ".lock")
	if err != nil {
		return nil, err
	}
	if realState == realWitness || realStateLock == realWitnessLock || realState == realWitnessLock || realWitness == realStateLock {
		return nil, errors.New("swarmwriter: witnessPath and its lock must be physically separate from statePath and its lock")
	}
	absRepo, err := filepath.Abs(cfg.RepoRoot)
	if err != nil {
		return nil, err
	}
	resolvedRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		return nil, err
	}
	gc, err := gitplumb.New(resolvedRepo)
	if err != nil {
		return nil, err
	}
	ws, err := NewWitnessStore(absWitness)
	if err != nil {
		return nil, err
	}
	pathEnv := sanitizePATH(os.Getenv("PATH"))
	gitBin, err := lookPathClean("git", pathEnv)
	if err != nil {
		return nil, err
	}
	c := &Coordinator{
		repoRoot:         resolvedRepo,
		gitBin:           gitBin,
		pathEnv:          pathEnv,
		git:              gc,
		statePath:        absState,
		stateLockPath:    absState + ".lock",
		allowedSigners:   cloneSigners(cfg.AllowedSigners),
		activeTrustEpoch: cfg.ActiveTrustEpoch,
		witness:          ws,
	}
	// Ensure initial state file exists with repo_generation >= 1.
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}
	if st.RepoGeneration == 0 {
		st.RepoGeneration = 1
		if err := c.saveStateUnlocked(st); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// SetTrustConfig updates the allowed signers and active trust epoch used by Finalize.
func (c *Coordinator) SetTrustConfig(allowedSigners []oath.SignerIdentity, activeTrustEpoch oath.Counter) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	c.allowedSigners = cloneSigners(allowedSigners)
	c.activeTrustEpoch = activeTrustEpoch
}

// RepoGeneration returns the current monotonic repository generation.
func (c *Coordinator) RepoGeneration() (oath.Counter, error) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return 0, err
	}
	defer unlock()
	st, err := c.loadStateUnlocked()
	if err != nil {
		return 0, err
	}
	return st.RepoGeneration, nil
}

// BumpRepoGeneration advances repo_generation, fencing out all prior callers.
func (c *Coordinator) BumpRepoGeneration() (oath.Counter, error) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return 0, err
	}
	defer unlock()
	st, err := c.loadStateUnlocked()
	if err != nil {
		return 0, err
	}
	st.RepoGeneration++
	if err := c.saveStateUnlocked(st); err != nil {
		return 0, err
	}
	return st.RepoGeneration, nil
}

// CreateSwarm initializes a new swarm pinned to baseOID with swarm_epoch=1.
func (c *Coordinator) CreateSwarm(ctx context.Context, swarmID, baseOID, owner string) (*SwarmRecord, error) {
	if err := validateID("swarmID", swarmID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(owner) == "" {
		return nil, errors.New("swarmwriter: owner must not be empty")
	}
	resolvedBase, err := c.git.RevParse(ctx, baseOID+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("swarmwriter: resolve baseOID commit: %w", err)
	}

	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}
	if _, exists := st.Swarms[swarmID]; exists {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("swarm %q already exists", swarmID), false, nil)
	}

	baseRef := SwarmRefPrefix + swarmID + "/base"
	if err := c.git.ConditionalUpdateRef(ctx, baseRef, resolvedBase, ""); err != nil {
		return nil, fmt.Errorf("swarmwriter: pin base ref %s: %w", baseRef, err)
	}

	now := time.Now().UTC()
	sw := &SwarmRecord{
		SwarmID:        swarmID,
		Owner:          owner,
		BaseCommit:     resolvedBase,
		BaseRef:        baseRef,
		RepoGeneration: st.RepoGeneration,
		SwarmEpoch:     1,
		Status:         SwarmActive,
		Slices:         make(map[string]SliceRecord),
		Pins: map[string]PinRecord{
			baseRef: {
				RefName:   baseRef,
				CommitOID: resolvedBase,
				Role:      "base",
				PinnedAt:  now,
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	st.Swarms[swarmID] = sw
	if err := c.saveStateUnlocked(st); err != nil {
		return nil, err
	}
	return cloneSwarm(sw), nil
}

// SubmitSlice pins a peer slice commit under refs/oath/swarms/<id>/slices/<peer>.
// Strictly enforces repo_generation, swarm_epoch, and active (non-frozen) state.
func (c *Coordinator) SubmitSlice(ctx context.Context, swarmID, peer, sliceCommitOID string, expectedGen, expectedEpoch oath.Counter) (*SliceRecord, error) {
	if err := validateID("swarmID", swarmID); err != nil {
		return nil, err
	}
	if err := validateID("peer", peer); err != nil {
		return nil, err
	}
	resolvedSlice, err := c.git.RevParse(ctx, sliceCommitOID+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("swarmwriter: resolve sliceCommitOID commit: %w", err)
	}

	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}
	sw, ok := st.Swarms[swarmID]
	if !ok {
		return nil, fmt.Errorf("swarmwriter: unknown swarm %q", swarmID)
	}
	if err := checkGenEpoch(st.RepoGeneration, sw.SwarmEpoch, expectedGen, expectedEpoch); err != nil {
		return nil, err
	}
	if sw.Status != SwarmActive {
		return nil, oath.NewGateError(oath.StatusStale, oath.ReasonHeadAdvanced,
			fmt.Sprintf("late slice rejected: swarm %q is in state %q (must be active)", swarmID, sw.Status), false, nil)
	}

	refName := SwarmRefPrefix + swarmID + "/slices/" + peer
	prevOID := ""
	if prev, exists := sw.Pins[refName]; exists && !prev.Released {
		prevOID = prev.CommitOID
	}
	if err := c.git.ConditionalUpdateRef(ctx, refName, resolvedSlice, prevOID); err != nil {
		return nil, fmt.Errorf("swarmwriter: pin slice ref %s: %w", refName, err)
	}

	now := time.Now().UTC()
	rec := SliceRecord{
		Peer:           peer,
		CommitOID:      resolvedSlice,
		RefName:        refName,
		RepoGeneration: st.RepoGeneration,
		SwarmEpoch:     sw.SwarmEpoch,
		SubmittedAt:    now,
	}
	if sw.Slices == nil {
		sw.Slices = make(map[string]SliceRecord)
	}
	if sw.Pins == nil {
		sw.Pins = make(map[string]PinRecord)
	}
	sw.Slices[peer] = rec
	sw.Pins[refName] = PinRecord{
		RefName:   refName,
		CommitOID: resolvedSlice,
		Role:      "slice",
		Peer:      peer,
		PinnedAt:  now,
	}
	sw.UpdatedAt = now
	if err := c.saveStateUnlocked(st); err != nil {
		return nil, err
	}
	return &rec, nil
}

// Pause transitions an active swarm to paused while preserving ALL Git pins.
func (c *Coordinator) Pause(ctx context.Context, swarmID string, expectedGen, expectedEpoch oath.Counter) (*SwarmRecord, error) {
	_ = ctx
	return c.transitionPauseResume(swarmID, expectedGen, expectedEpoch, SwarmActive, SwarmPaused)
}

// Resume transitions a paused swarm back to active while preserving ALL Git pins.
func (c *Coordinator) Resume(ctx context.Context, swarmID string, expectedGen, expectedEpoch oath.Counter) (*SwarmRecord, error) {
	_ = ctx
	return c.transitionPauseResume(swarmID, expectedGen, expectedEpoch, SwarmPaused, SwarmActive)
}

func (c *Coordinator) transitionPauseResume(swarmID string, expectedGen, expectedEpoch oath.Counter, from, to SwarmStatus) (*SwarmRecord, error) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}
	sw, ok := st.Swarms[swarmID]
	if !ok {
		return nil, fmt.Errorf("swarmwriter: unknown swarm %q", swarmID)
	}
	if err := checkGenEpoch(st.RepoGeneration, sw.SwarmEpoch, expectedGen, expectedEpoch); err != nil {
		return nil, err
	}
	if sw.Status != from {
		return nil, oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("swarm %q status %q cannot transition to %q (want %q)", swarmID, sw.Status, to, from), false, nil)
	}
	sw.Status = to
	sw.UpdatedAt = time.Now().UTC()
	if err := c.saveStateUnlocked(st); err != nil {
		return nil, err
	}
	return cloneSwarm(sw), nil
}

// PrepareCollect freezes the swarm against new slices and mints a unique collect_id.
func (c *Coordinator) PrepareCollect(ctx context.Context, swarmID string, expectedGen, expectedEpoch oath.Counter) (string, error) {
	_ = ctx
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return "", err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return "", err
	}
	sw, ok := st.Swarms[swarmID]
	if !ok {
		return "", fmt.Errorf("swarmwriter: unknown swarm %q", swarmID)
	}
	if err := checkGenEpoch(st.RepoGeneration, sw.SwarmEpoch, expectedGen, expectedEpoch); err != nil {
		return "", err
	}
	if sw.Status != SwarmActive {
		return "", oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("swarm %q cannot prepare collect from state %q", swarmID, sw.Status), false, nil)
	}
	collectID, err := mintCollectID(swarmID, sw.SwarmEpoch)
	if err != nil {
		return "", err
	}
	sw.Status = SwarmCollecting
	sw.ActiveCollectID = collectID
	sw.UpdatedAt = time.Now().UTC()
	if err := c.saveStateUnlocked(st); err != nil {
		return "", err
	}
	return collectID, nil
}

// Abort is serialized with Finalize under pubMu + flock. It bumps swarm_epoch
// and invalidates any in-flight collect_id and late slices.
func (c *Coordinator) Abort(ctx context.Context, swarmID string, expectedGen, expectedEpoch oath.Counter, reason string, pinExpiresAt *time.Time) (*SwarmRecord, error) {
	_ = ctx
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}
	sw, ok := st.Swarms[swarmID]
	if !ok {
		return nil, fmt.Errorf("swarmwriter: unknown swarm %q", swarmID)
	}
	if err := checkGenEpoch(st.RepoGeneration, sw.SwarmEpoch, expectedGen, expectedEpoch); err != nil {
		return nil, err
	}
	if sw.Status == SwarmFinalized {
		return nil, oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("swarm %q already finalized; cannot abort", swarmID), false, nil)
	}
	if sw.Status == SwarmAborted {
		return cloneSwarm(sw), nil
	}
	if sw.ActiveCollectID != "" {
		sw.InvalidatedCollectIDs = append(sw.InvalidatedCollectIDs, sw.ActiveCollectID)
		sw.ActiveCollectID = ""
	}
	sw.SwarmEpoch++
	sw.Status = SwarmAborted
	sw.AbortReason = reason
	if pinExpiresAt != nil {
		t := pinExpiresAt.UTC()
		sw.PinExpiresAt = &t
	}
	sw.UpdatedAt = time.Now().UTC()
	if err := c.saveStateUnlocked(st); err != nil {
		return nil, err
	}
	return cloneSwarm(sw), nil
}

// Finalize is serialized with Abort under pubMu + flock. It enforces:
//   - protected branch target_ref (refs/heads/* + valid git ref name)
//   - DSSE-signed AdmissionReceipt verified against role-scoped allowed signers
//   - ExpiresAt (now <= ExpiresAt) and active TrustEpoch
//   - all 3 fencing identities (repo_generation, swarm_epoch, collect_id)
//   - exact sole parent CommitParents(C) == [B] and CommitTree(C) == CandidateTree
//   - write-once binding per (project, ref, B, C) (R50)
//   - durable one-use waiver verification & consumption (R47)
//   - crash-safe reconciliation of pending_ref_update records before any cleanup.
func (c *Coordinator) Finalize(ctx context.Context, req FinalizeRequest) (*PublishedAdmissionRecord, error) {
	if strings.TrimSpace(req.CollectID) == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"finalize requires non-empty collect_id", false, nil)
	}
	if !strings.HasPrefix(req.TargetRef, "refs/heads/") || !gitplumb.IsValidGitRefName(req.TargetRef) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("target_ref %q must be a valid protected branch ref under refs/heads/", req.TargetRef), false, nil)
	}
	if req.ReceiptEnvelope == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"finalize requires a DSSE-signed AdmissionReceipt envelope", false, nil)
	}
	if req.Now.IsZero() {
		req.Now = time.Now().UTC()
	}

	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if len(c.allowedSigners) == 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"finalize refused: no allowed signers configured for admission receipt verification", false, nil)
	}

	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}

	// Cryptographic DSSE verification under oath-admission-v1 with role allowlist.
	stmt, _, err := receipt.VerifyEnvelopeQuorum(
		req.ReceiptEnvelope,
		oath.SSHSIGNamespaceAdmission,
		c.allowedSigners,
		AllowedAdmissionRoles,
		1,
		req.Now,
	)
	if err != nil {
		return nil, err
	}
	if stmt.PredicateType != oath.PredicateTypeAdmission {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("expected predicateType %q, got %q", oath.PredicateTypeAdmission, stmt.PredicateType), false, nil)
	}
	// NEW-P2-02: Bind statement subject sha256 to the signed predicate digest.
	predSum := sha256.Sum256(stmt.Predicate)
	predHex := hex.EncodeToString(predSum[:])
	subjectMatched := false
	for _, subj := range stmt.Subject {
		if strings.EqualFold(subj.Digest["sha256"], predHex) {
			subjectMatched = true
			break
		}
	}
	if !subjectMatched {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"admission envelope subject sha256 does not bind receipt predicate digest", false, nil)
	}

	// Strict AdmissionReceipt validation before touching state or refs.
	rec, err := receipt.ValidateAdmissionReceipt(stmt.Predicate)
	if err != nil {
		return nil, err
	}
	if rec.Status != oath.StatusEligible {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("finalize requires eligible receipt, got %q", rec.Status), false, nil)
	}
	if rec.ExpiresAt == nil {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"finalize requires admission receipt with explicit expires_at", false, nil)
	}
	if !req.Now.Before(*rec.ExpiresAt) {
		return nil, oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
			"admission receipt has expired", false, nil)
	}
	if c.activeTrustEpoch == 0 || rec.TrustEpoch != c.activeTrustEpoch {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("admission receipt trust_epoch %d does not match active trust_epoch %d", rec.TrustEpoch, c.activeTrustEpoch), false, nil)
	}
	recDigest, err := receipt.SHA256Canonical(rec)
	if err != nil {
		return nil, err
	}
	if req.ExpectedReceiptDigest != "" && req.ExpectedReceiptDigest != recDigest {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"receipt digest mismatch", false, nil)
	}

	// Normalize and deduplicate waiver_refs.
	waiverIDs := make([]string, 0, len(rec.WaiverRefs))
	seenWaiver := make(map[string]bool, len(rec.WaiverRefs))
	for _, rawWid := range rec.WaiverRefs {
		wid := strings.TrimSpace(rawWid)
		if wid == "" {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverInvalid,
				"admission receipt contains empty waiver_ref", false, nil)
		}
		if !seenWaiver[wid] {
			seenWaiver[wid] = true
			waiverIDs = append(waiverIDs, wid)
		}
	}
	bKey := bindingKeyString(rec.ProjectID, req.TargetRef, rec.BaseCommit, rec.CandidateCommit)

	// Idempotency and crash-recovery reconciliation for existing collect_id.
	if existing, ok := st.PublishedByKey[req.CollectID]; ok {
		if existing.SwarmID != req.SwarmID ||
			existing.TargetRef != req.TargetRef ||
			existing.ReceiptDigest != recDigest ||
			existing.RepoGeneration != req.ExpectedGen ||
			existing.SwarmEpoch != req.ExpectedEpoch {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("collect_id %q already recorded with conflicting inputs", req.CollectID), false, nil)
		}
		if existing.State == "published" {
			cp := existing
			return &cp, nil
		}
		// Reconcile pending_ref_update against live targetRef BEFORE any ref update or cleanup.
		liveOID, revErr := c.git.RevParse(ctx, req.TargetRef)
		if revErr == nil {
			landed := liveOID == existing.CandidateCommit
			if !landed {
				if isAnc, ancErr := c.git.IsAncestor(ctx, existing.CandidateCommit, liveOID); ancErr == nil && isAnc {
					landed = true
				}
			}
			if landed {
				existing.State = "published"
				st.PublishedByKey[req.CollectID] = existing
				if st.Bindings == nil {
					st.Bindings = make(map[string]string)
				}
				st.Bindings[bKey] = recDigest
				if len(waiverIDs) > 0 {
					if st.ConsumedWaivers == nil {
						st.ConsumedWaivers = make(map[string]bool)
					}
					for _, wid := range waiverIDs {
						st.ConsumedWaivers[wid] = true
					}
				}
				if sw, swOK := st.Swarms[req.SwarmID]; swOK {
					sw.Status = SwarmFinalized
					sw.PublishedCollectID = req.CollectID
					sw.ActiveCollectID = ""
					if req.PinExpiresAt != nil {
						t := req.PinExpiresAt.UTC()
						sw.PinExpiresAt = &t
					}
					sw.UpdatedAt = req.Now.UTC()
				}
				if err := c.saveStateUnlocked(st); err != nil {
					return nil, err
				}
				cp := existing
				return &cp, nil
			}
			if liveOID != existing.BaseCommit {
				return nil, oath.NewGateError(oath.StatusStale, oath.ReasonHeadAdvanced,
					fmt.Sprintf("pending finalize for collect_id %q cannot proceed: %s moved to %s", req.CollectID, req.TargetRef, liveOID), false, nil)
			}
		} else {
			return nil, oath.NewGateError(oath.StatusInconclusive, oath.ReasonInfraFault,
				fmt.Sprintf("cannot reconcile pending collect_id %q: rev-parse %s failed", req.CollectID, req.TargetRef), true, revErr)
		}
	}

	sw, ok := st.Swarms[req.SwarmID]
	if !ok {
		return nil, fmt.Errorf("swarmwriter: unknown swarm %q", req.SwarmID)
	}
	if err := checkGenEpoch(st.RepoGeneration, sw.SwarmEpoch, req.ExpectedGen, req.ExpectedEpoch); err != nil {
		return nil, err
	}
	for _, inv := range sw.InvalidatedCollectIDs {
		if inv == req.CollectID {
			return nil, oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
				fmt.Sprintf("collect_id %q was invalidated by abort", req.CollectID), false, nil)
		}
	}
	if sw.Status != SwarmCollecting || sw.ActiveCollectID != req.CollectID {
		return nil, oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("swarm %q not collecting with collect_id %q (status=%q active=%q)",
				req.SwarmID, req.CollectID, sw.Status, sw.ActiveCollectID), false, nil)
	}
	if rec.TargetRef != req.TargetRef || rec.BaseCommit != sw.BaseCommit {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			"receipt target_ref or base_commit does not match swarm", false, nil)
	}

	// Verify candidate commit tree matches signed receipt.
	actualTree, err := c.git.CommitTree(ctx, rec.CandidateCommit)
	if err != nil {
		return nil, fmt.Errorf("swarmwriter: commit tree %s: %w", rec.CandidateCommit, err)
	}
	if actualTree != rec.CandidateTree {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("candidate tree mismatch: got %s want %s", actualTree, rec.CandidateTree), false, nil)
	}

	// Enforce exact sole parent: CommitParents(C) == [B] (R49, §6).
	parents, err := c.git.CommitParents(ctx, rec.CandidateCommit)
	if err != nil {
		return nil, fmt.Errorf("swarmwriter: commit parents %s: %w", rec.CandidateCommit, err)
	}
	if len(parents) != 1 || parents[0] != rec.BaseCommit {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonSpecMismatch,
			fmt.Sprintf("candidate %s must have exact sole parent %s, got %v", rec.CandidateCommit, rec.BaseCommit, parents), false, nil)
	}

	// Write-once binding per (project, ref, B, C) (R50).
	if st.Bindings == nil {
		st.Bindings = make(map[string]string)
	}
	_, isRetrySameCollect := st.PublishedByKey[req.CollectID]
	bindingCreated := false
	if existingDigest, exists := st.Bindings[bKey]; exists {
		if existingDigest != recDigest {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonReceiptAlreadyBound,
				fmt.Sprintf("binding slot already bound to digest %q, rejecting %q", existingDigest, recDigest), false, nil)
		}
	} else {
		bindingCreated = true
	}

	// Durable one-use waiver verification (R47).
	if st.ConsumedWaivers == nil {
		st.ConsumedWaivers = make(map[string]bool)
	}
	newlyConsumed := make([]string, 0, len(waiverIDs))
	if !isRetrySameCollect {
		for _, wid := range waiverIDs {
			if st.ConsumedWaivers[wid] {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonWaiverAlreadyConsumed,
					fmt.Sprintf("one-use waiver %q has already been consumed", wid), false, nil)
			}
			newlyConsumed = append(newlyConsumed, wid)
		}
	}

	// Persist pending record, write-once binding, and consumed waivers BEFORE ref CAS.
	var pubRec PublishedAdmissionRecord
	if isRetrySameCollect {
		pubRec = st.PublishedByKey[req.CollectID]
	} else {
		st.NextSeq++
		pubRec = PublishedAdmissionRecord{
			TransitionSeq:   st.NextSeq,
			SwarmID:         req.SwarmID,
			TargetRef:       req.TargetRef,
			BaseCommit:      rec.BaseCommit,
			CandidateCommit: rec.CandidateCommit,
			CandidateTree:   actualTree,
			RepoGeneration:  st.RepoGeneration,
			SwarmEpoch:      sw.SwarmEpoch,
			CollectID:       req.CollectID,
			ReceiptDigest:   recDigest,
			Receipt:         *rec,
			State:           "pending_ref_update",
			PublishedAt:     req.Now.UTC(),
		}
	}
	st.PublishedByKey[req.CollectID] = pubRec
	st.Bindings[bKey] = recDigest
	for _, wid := range newlyConsumed {
		st.ConsumedWaivers[wid] = true
	}
	if err := c.saveStateUnlocked(st); err != nil {
		return nil, err
	}

	// Atomically advance targetRef: B -> C.
	if err := c.git.ConditionalUpdateRef(ctx, req.TargetRef, rec.CandidateCommit, rec.BaseCommit); err != nil {
		// NEVER delete pending_ref_update without proving C did NOT land on targetRef.
		liveOID, revErr := c.git.RevParse(ctx, req.TargetRef)
		if revErr == nil {
			if liveOID == rec.CandidateCommit {
				pubRec.State = "published"
				st.PublishedByKey[req.CollectID] = pubRec
				sw.Status = SwarmFinalized
				sw.PublishedCollectID = req.CollectID
				sw.ActiveCollectID = ""
				if req.PinExpiresAt != nil {
					t := req.PinExpiresAt.UTC()
					sw.PinExpiresAt = &t
				}
				sw.UpdatedAt = req.Now.UTC()
				if saveErr := c.saveStateUnlocked(st); saveErr != nil {
					return nil, saveErr
				}
				cp := pubRec
				return &cp, nil
			}
			isAnc, ancErr := c.git.IsAncestor(ctx, rec.CandidateCommit, liveOID)
			if ancErr == nil && isAnc {
				pubRec.State = "published"
				st.PublishedByKey[req.CollectID] = pubRec
				sw.Status = SwarmFinalized
				sw.PublishedCollectID = req.CollectID
				sw.ActiveCollectID = ""
				if req.PinExpiresAt != nil {
					t := req.PinExpiresAt.UTC()
					sw.PinExpiresAt = &t
				}
				sw.UpdatedAt = req.Now.UTC()
				if saveErr := c.saveStateUnlocked(st); saveErr != nil {
					return nil, saveErr
				}
				cp := pubRec
				return &cp, nil
			}
			if ancErr == nil && !isAnc {
				// Proven C did NOT land on targetRef; safe to remove pending marker.
				delete(st.PublishedByKey, req.CollectID)
				if bindingCreated {
					delete(st.Bindings, bKey)
				}
				for _, wid := range newlyConsumed {
					delete(st.ConsumedWaivers, wid)
				}
				_ = c.saveStateUnlocked(st)
			}
		}
		return nil, err
	}

	pubRec.State = "published"
	st.PublishedByKey[req.CollectID] = pubRec
	sw.Status = SwarmFinalized
	sw.PublishedCollectID = req.CollectID
	sw.ActiveCollectID = ""
	if req.PinExpiresAt != nil {
		t := req.PinExpiresAt.UTC()
		sw.PinExpiresAt = &t
	}
	sw.UpdatedAt = req.Now.UTC()
	if err := c.saveStateUnlocked(st); err != nil {
		return nil, err
	}
	cp := pubRec
	return &cp, nil
}

// RecoverDerivedState reconciles derived swarm status against the actual
// published transition history on targetRef after an interruption/crash.
// Never deletes receipts, active pins, or retained audit records.
func (c *Coordinator) RecoverDerivedState(ctx context.Context, targetRef string) (*RecoveryReport, error) {
	liveOID, err := c.git.RevParse(ctx, targetRef)
	if err != nil {
		return nil, fmt.Errorf("swarmwriter: rev-parse %s: %w", targetRef, err)
	}

	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}

	report := &RecoveryReport{
		TargetRef:        targetRef,
		LiveTargetCommit: liveOID,
	}
	dirty := false
	// Deterministic iteration over collect IDs.
	keys := make([]string, 0, len(st.PublishedByKey))
	for k := range st.PublishedByKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		pub := st.PublishedByKey[k]
		if pub.TargetRef != targetRef {
			continue
		}
		landed := pub.CandidateCommit == liveOID
		if !landed {
			ok, ancErr := c.git.IsAncestor(ctx, pub.CandidateCommit, liveOID)
			if ancErr == nil && ok {
				landed = true
			}
		}
		if landed {
			report.VerifiedRecords++
			if pub.State != "published" {
				pub.State = "published"
				st.PublishedByKey[k] = pub
				dirty = true
			}
			if sw, ok := st.Swarms[pub.SwarmID]; ok && sw.Status != SwarmFinalized {
				sw.Status = SwarmFinalized
				sw.PublishedCollectID = pub.CollectID
				sw.ActiveCollectID = ""
				sw.UpdatedAt = time.Now().UTC()
				report.RecoveredSwarms = append(report.RecoveredSwarms, pub.SwarmID)
				dirty = true
			}
		}
	}
	if dirty {
		if err := c.saveStateUnlocked(st); err != nil {
			return nil, err
		}
	}
	return report, nil
}

// ReleasePin deletes a swarm pin ONLY after re-verifying:
//  1. refName belongs to refs/oath/swarms/<swarmID>/ and is tracked,
//  2. callerOwner matches sw.Owner,
//  3. swarm is in a terminal state (finalized or aborted), AND
//  4. pin expiry timestamp is set and now >= PinExpiresAt.
func (c *Coordinator) ReleasePin(ctx context.Context, swarmID, refName, callerOwner string, now time.Time) error {
	if err := validateID("swarmID", swarmID); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	expectedPrefix := SwarmRefPrefix + swarmID + "/"
	if !strings.HasPrefix(refName, expectedPrefix) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("ref %q does not belong to swarm %q", refName, swarmID), false, nil)
	}

	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return err
	}
	sw, ok := st.Swarms[swarmID]
	if !ok {
		return fmt.Errorf("swarmwriter: unknown swarm %q", swarmID)
	}
	// Re-verify ownership.
	if callerOwner == "" || callerOwner != sw.Owner {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("caller %q is not owner of swarm %q", callerOwner, swarmID), false, nil)
	}
	// Re-verify terminal state.
	if sw.Status != SwarmFinalized && sw.Status != SwarmAborted {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("cannot release pin while swarm %q is in non-terminal state %q", swarmID, sw.Status), false, nil)
	}
	// Re-verify expiry.
	if sw.PinExpiresAt == nil || now.Before(*sw.PinExpiresAt) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("cannot release pin for swarm %q before expiry", swarmID), false, nil)
	}
	pin, exists := sw.Pins[refName]
	if !exists {
		return fmt.Errorf("swarmwriter: unknown pin %q for swarm %q", refName, swarmID)
	}
	if pin.Released {
		return nil
	}

	if err := c.deleteRefConditional(ctx, refName, pin.CommitOID); err != nil {
		return err
	}
	pin.Released = true
	sw.Pins[refName] = pin
	sw.UpdatedAt = now.UTC()
	return c.saveStateUnlocked(st)
}

// ProtectFromGC verifies that every non-released pin for swarmID remains
// reachable via Git rev-list, and counts retained receipts and audit records
// (which are never deleted by GC).
func (c *Coordinator) ProtectFromGC(ctx context.Context, swarmID string) (*GCProtectionReport, error) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, err
	}
	sw, ok := st.Swarms[swarmID]
	if !ok {
		return nil, fmt.Errorf("swarmwriter: unknown swarm %q", swarmID)
	}

	report := &GCProtectionReport{
		SwarmID:           swarmID,
		RetainedReceipts:  len(st.PublishedByKey),
		RetainedAuditRefs: len(st.RetainedAuditIDs),
	}
	pinNames := make([]string, 0, len(sw.Pins))
	for name := range sw.Pins {
		pinNames = append(pinNames, name)
	}
	sort.Strings(pinNames)

	for _, name := range pinNames {
		pin := sw.Pins[name]
		if pin.Released {
			continue
		}
		out, _, _, err := c.runGit(ctx, nil, "rev-list", "-n", "1", name)
		if err != nil || strings.TrimSpace(string(out)) != pin.CommitOID {
			report.MissingPins = append(report.MissingPins, name)
			continue
		}
		report.ReachablePins = append(report.ReachablePins, name)
	}
	return report, nil
}

// RecordRetainedAuditID registers an audit record ID that GC must preserve.
func (c *Coordinator) RecordRetainedAuditID(auditID string) error {
	if strings.TrimSpace(auditID) == "" {
		return errors.New("swarmwriter: auditID must not be empty")
	}
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return err
	}
	defer unlock()

	st, err := c.loadStateUnlocked()
	if err != nil {
		return err
	}
	for _, existing := range st.RetainedAuditIDs {
		if existing == auditID {
			return nil
		}
	}
	st.RetainedAuditIDs = append(st.RetainedAuditIDs, auditID)
	return c.saveStateUnlocked(st)
}

// GetSwarm returns a defensive copy of a swarm's current state.
func (c *Coordinator) GetSwarm(swarmID string) (*SwarmRecord, bool, error) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, false, err
	}
	sw, ok := st.Swarms[swarmID]
	if !ok {
		return nil, false, nil
	}
	return cloneSwarm(sw), true, nil
}

// GetPublishedByCollectID looks up the durable admission record for collectID.
func (c *Coordinator) GetPublishedByCollectID(collectID string) (*PublishedAdmissionRecord, bool, error) {
	c.pubMu.Lock()
	defer c.pubMu.Unlock()
	unlock, err := lockFileExclusive(c.stateLockPath)
	if err != nil {
		return nil, false, err
	}
	defer unlock()
	st, err := c.loadStateUnlocked()
	if err != nil {
		return nil, false, err
	}
	rec, ok := st.PublishedByKey[collectID]
	if !ok {
		return nil, false, nil
	}
	cp := rec
	return &cp, true, nil
}

// RecordWitness writes an unrelated witness record using the physically
// separate witness store and lock. NEVER acquires pubMu or stateLockPath.
func (c *Coordinator) RecordWitness(w WitnessRecord) error {
	return c.witness.Append(w)
}

// ListWitnesses reads witness records using ONLY the witness lock.
func (c *Coordinator) ListWitnesses() ([]WitnessRecord, error) {
	return c.witness.List()
}

func (c *Coordinator) loadStateUnlocked() (*persistedSwarmState, error) {
	if fi, err := os.Lstat(c.statePath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("swarmwriter: refusing symlink state path %q", c.statePath)
	}
	f, err := os.OpenFile(c.statePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &persistedSwarmState{
				SchemaVersion:   SchemaVersionSwarmState,
				RepoGeneration:  1,
				Swarms:          make(map[string]*SwarmRecord),
				PublishedByKey:  make(map[string]PublishedAdmissionRecord),
				Bindings:        make(map[string]string),
				ConsumedWaivers: make(map[string]bool),
			}, nil
		}
		return nil, fmt.Errorf("swarmwriter: read state: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return nil, fmt.Errorf("swarmwriter: read state: %w", err)
	}
	if len(data) > maxStateBytes {
		return nil, fmt.Errorf("swarmwriter: state exceeds %d byte cap", maxStateBytes)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return &persistedSwarmState{
			SchemaVersion:   SchemaVersionSwarmState,
			RepoGeneration:  1,
			Swarms:          make(map[string]*SwarmRecord),
			PublishedByKey:  make(map[string]PublishedAdmissionRecord),
			Bindings:        make(map[string]string),
			ConsumedWaivers: make(map[string]bool),
		}, nil
	}
	var st persistedSwarmState
	if err := receipt.DecodeStrictJSON(data, &st); err != nil {
		return nil, fmt.Errorf("swarmwriter: decode state: %w", err)
	}
	if st.SchemaVersion != SchemaVersionSwarmState {
		return nil, fmt.Errorf("swarmwriter: unsupported state schema %q", st.SchemaVersion)
	}
	if st.Swarms == nil {
		st.Swarms = make(map[string]*SwarmRecord)
	}
	if st.PublishedByKey == nil {
		st.PublishedByKey = make(map[string]PublishedAdmissionRecord)
	}
	if st.Bindings == nil {
		st.Bindings = make(map[string]string)
	}
	if st.ConsumedWaivers == nil {
		st.ConsumedWaivers = make(map[string]bool)
	}
	return &st, nil
}

func (c *Coordinator) saveStateUnlocked(st *persistedSwarmState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	canon, err := receipt.CanonicalizeJSON(raw)
	if err != nil {
		return err
	}
	return writeFileAtomic(c.statePath, canon, 0o600)
}

func (c *Coordinator) deleteRefConditional(ctx context.Context, refName, expectedOldOID string) error {
	var stdin bytes.Buffer
	stdin.WriteString("start\x00delete ")
	stdin.WriteString(refName)
	stdin.WriteByte(0)
	stdin.WriteString(strings.ToLower(expectedOldOID))
	stdin.WriteByte(0)
	stdin.WriteString("prepare\x00commit\x00")

	_, stderr, _, err := c.runGit(ctx, stdin.Bytes(), "update-ref", "--stdin", "-z")
	if err != nil {
		return oath.NewGateError(oath.StatusStale, oath.ReasonHeadAdvanced,
			fmt.Sprintf("delete ref %s failed: %s", refName, strings.TrimSpace(string(stderr))), false, err)
	}
	return nil
}

func (c *Coordinator) runGit(ctx context.Context, stdin []byte, subArgs ...string) ([]byte, []byte, int, error) {
	args := []string{
		"-C", c.repoRoot,
		"--no-replace-objects",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.autocrlf=false",
		"-c", "core.safecrlf=false",
		"-c", "core.eol=lf",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.quotePath=false",
		"-c", "core.attributesFile=/dev/null",
		"-c", "core.excludesFile=/dev/null",
		"-c", "gpg.program=/dev/null",
		"-c", "protocol.file.allow=never",
		"-c", "safe.bareRepository=all",
		"-c", "safe.directory=" + c.repoRoot,
	}
	args = append(args, subArgs...)
	cmd := exec.CommandContext(ctx, c.gitBin, args...)
	cmd.Env = []string{
		"PATH=" + c.pathEnv,
		"HOME=/nonexistent",
		"XDG_CONFIG_HOME=/nonexistent",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_REPLACE_REF_BASE=refs/oath-no-replace-never/",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_PAGER=cat",
		"LC_ALL=C",
		"TZ=UTC",
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return stdout.Bytes(), stderr.Bytes(), exitErr.ExitCode(), err
		}
		return stdout.Bytes(), stderr.Bytes(), -1, err
	}
	return stdout.Bytes(), stderr.Bytes(), exitCode, nil
}

func checkGenEpoch(curGen, curEpoch, expGen, expEpoch oath.Counter) error {
	if expGen != curGen {
		return oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("stale repo_generation: got %d want %d", expGen, curGen), false, nil)
	}
	if expEpoch != curEpoch {
		return oath.NewGateError(oath.StatusStale, oath.ReasonAuthoritativeConflict,
			fmt.Sprintf("stale swarm_epoch: got %d want %d", expEpoch, curEpoch), false, nil)
	}
	return nil
}

func mintCollectID(swarmID string, epoch oath.Counter) (string, error) {
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	return fmt.Sprintf("collect-%s-e%d-%s", swarmID, epoch, hex.EncodeToString(rnd[:])), nil
}

func validateID(kind, id string) error {
	if id == "" || len(id) > 128 || strings.Contains(id, "..") || strings.HasPrefix(id, "-") || strings.HasPrefix(id, ".") {
		return fmt.Errorf("swarmwriter: invalid %s %q", kind, id)
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
		if !ok {
			return fmt.Errorf("swarmwriter: illegal character in %s %q", kind, id)
		}
	}
	return nil
}

func cloneSwarm(sw *SwarmRecord) *SwarmRecord {
	cp := *sw
	if sw.InvalidatedCollectIDs != nil {
		cp.InvalidatedCollectIDs = append([]string(nil), sw.InvalidatedCollectIDs...)
	}
	cp.Slices = make(map[string]SliceRecord, len(sw.Slices))
	for k, v := range sw.Slices {
		cp.Slices[k] = v
	}
	cp.Pins = make(map[string]PinRecord, len(sw.Pins))
	for k, v := range sw.Pins {
		cp.Pins[k] = v
	}
	if sw.PinExpiresAt != nil {
		t := *sw.PinExpiresAt
		cp.PinExpiresAt = &t
	}
	return &cp
}

func bindingKeyString(projectID, targetRef, baseCommit, candidateCommit string) string {
	b, _ := json.Marshal([]string{projectID, targetRef, baseCommit, candidateCommit})
	return string(b)
}

func cloneSigners(in []oath.SignerIdentity) []oath.SignerIdentity {
	if len(in) == 0 {
		return nil
	}
	out := make([]oath.SignerIdentity, len(in))
	copy(out, in)
	return out
}

func rejectDirectSymlink(path, label string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("swarmwriter: refusing symlink %s %q", label, path)
	}
	return nil
}

// resolvePathWithSymlinks resolves symlinks using the longest existing ancestor
// so non-existent leaf files under symlinked directories are still canonicalized.
func resolvePathWithSymlinks(p string) (string, error) {
	clean := filepath.Clean(p)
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
			return "", fmt.Errorf("swarmwriter: eval symlinks %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func lockFileExclusive(lockPath string) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	if err := rejectDirectSymlink(lockPath, "lock path"); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := rejectDirectSymlink(path, "target path"); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".oath-swarm-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sanitizePATH(raw string) string {
	const fallback = "/usr/bin:/bin"
	if raw == "" {
		return fallback
	}
	parts := filepath.SplitList(raw)
	seen := make(map[string]struct{}, len(parts))
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || strings.IndexByte(p, 0) >= 0 || !filepath.IsAbs(p) {
			continue
		}
		norm := filepath.Clean(p)
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		clean = append(clean, norm)
	}
	if len(clean) == 0 {
		return fallback
	}
	return strings.Join(clean, string(os.PathListSeparator))
}

func lookPathClean(file, cleanPATH string) (string, error) {
	for _, dir := range filepath.SplitList(cleanPATH) {
		cand := filepath.Join(dir, file)
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			continue
		}
		if info.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
}
