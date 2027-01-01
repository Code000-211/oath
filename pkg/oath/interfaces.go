package oath

import (
	"context"
	"io"
	"time"
)

// GitDiffEntry describes one changed path between B and C from raw NUL-safe Git plumbing.
type GitDiffEntry struct {
	Status       string // "A", "M", "D", "R", "C", "T"
	OldPath      string
	NewPath      string
	OldMode      string
	NewMode      string
	OldOID       string
	NewOID       string
	SymlinkTarget string
}

// CapabilityProbe captures real target repository and publisher capabilities (Phase 0, R49).
type CapabilityProbe struct {
	GitVersion             string   `json:"git_version"`
	GitMeetsMinimum        bool     `json:"git_meets_minimum"` // >= 2.38
	TargetRef              string   `json:"target_ref"`
	BaseCommit             string   `json:"base_commit,omitempty"`
	SupportsMergeTree      bool     `json:"supports_merge_tree"`
	SupportsAtomicPush     bool     `json:"supports_atomic_push"`
	CompetingWritePaths    []string `json:"competing_write_paths,omitempty"`
	SoleParentEnforceable  bool     `json:"sole_parent_enforceable"`
	RecommendedMode        DeploymentMode `json:"recommended_mode"`
	Blockers               []string `json:"blockers,omitempty"`
}

// GitPlumbing defines hardened Git >= 2.38 operations (internal/gitplumb).
type GitPlumbing interface {
	RepoRoot() string
	Version(ctx context.Context) (string, error)
	RevParse(ctx context.Context, rev string) (string, error)
	CommitTree(ctx context.Context, commitOID string) (string, error)
	CommitParents(ctx context.Context, commitOID string) ([]string, error)
	ReadBlobAt(ctx context.Context, commitOrTree, relPath string) ([]byte, error)
	BuildSourceManifest(ctx context.Context, commitOID string, allowSubmodules, allowLFS bool) (*SourceManifest, error)
	DiffTree(ctx context.Context, baseOID, candOID string) ([]GitDiffEntry, error)
	MaterializeIsolatedCheckout(ctx context.Context, commitOID, destDir string) error
	ProbeCapabilities(ctx context.Context, targetRef string) (*CapabilityProbe, error)
	ConditionalUpdateRef(ctx context.Context, refName, newOID, expectedOldOID string) error
	IsAncestor(ctx context.Context, ancestorOID, descendantOID string) (bool, error)
}

// DiffClassificationResult holds the non-cancellable pre-flight classification over B -> T (§3).
type DiffClassificationResult struct {
	Class                 ChangeClass         `json:"class"`
	DiffDigest            string              `json:"diff_digest"`
	TouchedZones          []Zone              `json:"touched_zones"`
	SpecPathsTouched      []string            `json:"spec_paths_touched,omitempty"`
	ControlPathsTouched   []string            `json:"control_paths_touched,omitempty"`
	ProhibitedFindings    []DiagnosticFinding `json:"prohibited_findings,omitempty"`
	ReviewReasons         []OpenDecision      `json:"review_reasons,omitempty"`
	PlatformCollisions    []string            `json:"platform_collisions,omitempty"`
	EscapingSymlinks      []string            `json:"escaping_symlinks,omitempty"`
}

// InventoryReconcileInput drives the 3-step non-demoting inventory algorithm (§3, R07, R08, R21).
type InventoryReconcileInput struct {
	Policy              *Policy
	TargetPlatform      string
	AcceptedInventory   Inventory
	SignedRequirements  Inventory
	AuthorizedRenames   map[string]string // oldID -> newID
	AuthorizedRetires   map[string]bool   // caseID -> mandatesAbsence (true = fail if still present; false = active keeps original commitment!)
	ApprovedAdditions   []InventoryCase
	ObservedCases       []ObservedCase
	ObservedByCandidate bool // true if candidate-only self-report (cannot satisfy independent obligations)
}

// InventoryReconcileResult holds the computed required obligations, failures, and next_inventory.
type InventoryReconcileResult struct {
	ExpectedInventory Inventory
	NextInventory     Inventory
	MissingCases      []string
	FailedCases       []string
	SkippedCases      []string
	DuplicateCases    []string
	IncompleteCases   []string
	UnclassifiedCases []string
	DowngradeReasons  []DiagnosticFinding
	Passed            bool
}

// EnrollmentMode describes which of the 3 profile enrollment paths applies (R13, R14).
type EnrollmentMode string

const (
	EnrollmentExecutableOnB    EnrollmentMode = "executable_on_b"
	EnrollmentGenuinelyNewArea EnrollmentMode = "genuinely_new_area"
	EnrollmentMigration        EnrollmentMode = "incompatible_migration"
)

// EnrollmentRequest captures inputs for 3-path profile enrollment validation.
type EnrollmentRequest struct {
	Profile                 string
	RootManifestAbsentOnB   bool
	HasPredecessorOrHistory bool
	HasInheritedObligations bool
	BaselineLost            bool
	TechnicalImpossibility  bool
	ImpossibilityEvidence   string
	BaselineRanOnB          bool
	BaselineTimedOut        bool
	IndependentInventory    *Inventory
	CandidateDerivedList    bool
	MigrationMappedAndAuth  bool
}

// PolicyEngine defines policy loading, diff classification, enrollment, and 3-step inventory (internal/policy).
type PolicyEngine interface {
	ParsePolicy(raw []byte) (*Policy, error)
	ClassifyZone(pol *Policy, relPath string) Zone
	ClassifyDiff(pol *Policy, diff []GitDiffEntry, manifest *SourceManifest) (*DiffClassificationResult, error)
	ValidateEnrollment(req EnrollmentRequest) (EnrollmentMode, error)
	ReconcileInventory(in InventoryReconcileInput) (*InventoryReconcileResult, error)
	CheckAssuranceDowngrade(committed, observed AssuranceDimensions, hardFloor AssuranceDimensions) []DiagnosticFinding
}

// SignerIdentity represents an authenticated SSHSIG signer loaded from allowed_signers.
type SignerIdentity struct {
	Principal   string
	Role        string // e.g. "verifier", "maintainer", "publisher", "auditor"
	PublicKey   string // OpenSSH public key line
	KeyID       string
	Revoked     bool
	Namespaces  []string
	ValidAfter  *time.Time
	ValidBefore *time.Time
}

// ReceiptService handles strict JCS, SSHSIG/DSSE signing, verification, and quarantine (internal/receipt).
type ReceiptService interface {
	CanonicalizeJSON(raw []byte) ([]byte, error)
	DecodeStrictJSON(raw []byte, dst any) error
	SHA256Canonical(v any) (string, error)
	SignStatement(stmt *InTotoStatement, namespace string, keyID string, privKey any) (*DSSEEnvelope, error)
	VerifyEnvelope(env *DSSEEnvelope, namespace string, allowed []SignerIdentity, requiredRoles []string) (*InTotoStatement, *SignerIdentity, error)
	ValidateVerifierOutcome(raw []byte, expectedSalt string, expectedObservableDigest string) (*VerifierOutcome, error)
	ValidateAdmissionReceipt(raw []byte) (*AdmissionReceipt, error)
	ValidateWaiver(waiver *Waiver, pol *Policy, baseCommit, candCommit, treeDigest, diffDigest string, now time.Time) error
	SanitizePeerFinding(f DiagnosticFinding, hidden bool) DiagnosticFinding
	BuildAuditRecord(raw []byte, maxBytes int, reasonCode, retentionPolicy string) (*AuditRecord, []byte)
}

// OracleControl defines positive and negative controls for mandatory oracle qualification (R02, R18, R24).
type OracleControl struct {
	OracleID             string
	GoodWitnessPassed    bool
	GoodWitnessError     string
	BadVariantPassed     bool
	BadVariantFailReason string
	ExpectedFailReason   string
	BadVariantError      string
	PremisesSatisfiable  bool
	EmptyDomainApproved  bool
	ExposedToAgent       bool // R03: exposed examples cannot count as held-out secrecy
	IsHeldOut            bool
}

// RunSpec defines one independent-observer execution of a test suite (internal/runner).
type RunSpec struct {
	ProjectID            string
	RunID                string
	ShardID              string
	WorkDir              string
	Command              string
	Args                 []string
	AllowedEnv           map[string]string
	Platform             string
	Profile              string
	Purpose              string
	Group                string
	TrustDomain          string
	IsolationTier        IsolationTier
	IsolationProps       IsolationProperties
	NoCache              bool
	BuildCacheDir        string
	Timeout              time.Duration
	MaxOutputBytes       int
	ExpectedPackages     []string            // authorized Go package search scope (R33)
	ExpectedScope        []string            // inherited required case IDs
	PreDeclaredPlatforms map[string]PlatformRule
	ClaimMappings        map[string][]string // caseID -> claimIDs
}

// RunResult captures the independent observer's verified execution result.
type RunResult struct {
	RunID               string
	ExitCode            int
	TimedOut            bool
	StreamTruncated     bool
	StreamClosedCleanly bool
	InfraFault          bool
	InfraFaultReason    string
	EnvironmentDigest   string
	InvocationDigest    string
	CommandDigest       string
	RawStdout           []byte
	RawStderr           []byte
	ObservedCases       []ObservedCase
	CaseClaimLinks      []CaseClaimLink
	UnmappedClaims      []string
	ExecutionError      NullableError
	DomainVerdict       DomainVerdict
}

// GoTestParseOptions configures strict `go test -json` leaf subtest parsing (internal/adapter/gotest).
type GoTestParseOptions struct {
	Platform             string
	Purpose              string
	IndependentObserver  bool
	ExpectedPackages     []string
	ExpectedCases        []string
	PreDeclaredPlatforms map[string]PlatformRule
	ClaimMappings        map[string][]string
}

// GoTestParseResult holds exact per-leaf outcomes from `go test -json`.
type GoTestParseResult struct {
	ObservedCases     []ObservedCase
	CaseClaimLinks    []CaseClaimLink
	MissingCases      []string
	UnmappedClaims    []string
	DuplicateCases    []string
	BuildFailedPkgs   []string
	EarlyExitPkgs     []string
	ZeroCaseSuite     bool
	StreamValid       bool
	StreamError       string
}

// GoTestAdapter parses and reconciles `go test -json -count=1` output.
type GoTestAdapter interface {
	ParseStream(r io.Reader, opts GoTestParseOptions) (*GoTestParseResult, error)
}

// HandoffResolution is the result of resolving protected assignments against candidate C (R37-R42).
type HandoffResolution struct {
	Status              GateStatus
	ReasonCode          string
	ExpectedSpecDigest  string
	ActualSpecDigest    string
	Snapshot            AssignmentSnapshot
	NeedsSpecChange     bool
	SpecApproved        bool
	OpenDecisions       []OpenDecision
	ApprovalRefs        []string
}

// ReceiptBindingKey uniquely identifies the write-once eligible publication slot (§5, §6).
type ReceiptBindingKey struct {
	ProjectID       string
	TargetRef       string
	BaseCommit      string
	CandidateCommit string
}

// GateInput supplies all inputs for a single deterministic evaluation of B -> C (internal/gate).
type GateInput struct {
	Mode                   DeploymentMode
	Scope                  string // "check" or "gate"
	ProjectID              string
	TargetRef              string
	BaseCommit             string
	CandidateCommit        string
	View                   AuthoritativeView
	Policy                    *Policy
	ProposedPolicy            *Policy // optional candidate policy parsed when .oath/policy.json changed
	ProposedPolicyDigest      string  // optional candidate policy digest when .oath/policy.json changed
	ExpectedObservableDigest  string  // optional expected observable_inputs_digest for implementation outcomes
	ConfiguredRequiredSigners []string // authorized signers from protected view V (never derived from observed signers)
	ParentSpecDigest          string
	CandidateSpecDigest       string
	DetachedSpecDigest        string // if both tracked and detached exist and differ -> halt!
	Diff                      []GitDiffEntry
	SourceManifest            *SourceManifest
	AcceptedInventory         Inventory
	SignedRequirements        Inventory
	AuthorizedRenames         map[string]string
	AuthorizedRetires         map[string]bool
	ApprovedAdditions         []InventoryCase
	AssignmentSnapshot        AssignmentSnapshot
	VerifierOutcomes          []*VerifierOutcome
	VerifiedSigners           map[string]SignerIdentity   // outcome runID -> verified signer
	VerifiedWaiverSigners     map[string][]SignerIdentity // waiverID -> cryptographically verified signers
	Waivers                   []*Waiver
	ConsumedWaiverIDs      map[string]bool
	OracleControls         []OracleControl
	Platform               string
	Now                    time.Time
	CrossJobImportUsed     bool
	CrossJobProvenanceOK   bool
	SelectiveReuseUsed     bool
	SelectiveReuseProven   bool
	LiveHeadCommit         string // optional staleness check against BaseCommit
	LiveViewDigest         string // optional staleness check against View.ViewDigest
}

// GateOutput returns the exact typed decision: either AdmissionReceipt (eligible) OR GateEvaluation (open/blocked).
type GateOutput struct {
	Status           GateStatus
	ExitCode         ExitCode
	ReasonCode       string
	Retryable        bool
	Receipt          *AdmissionReceipt // non-nil ONLY when Status == StatusEligible (or StatusLanded)
	Evaluation       *GateEvaluation   // non-nil when Status != StatusEligible
	DiffClass        *DiffClassificationResult
	InventoryResult  *InventoryReconcileResult
	Findings         []DiagnosticFinding
	CLISummary       CLISummary
}
