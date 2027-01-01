// Package gate implements the unified deterministic Core gate evaluator
// (R01-R64 Core invariants, SPEC §5, Freeze-Review Addendum §2A/§2B).
package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/internal/review"
	"github.com/Code000-211/oath/internal/runner"
	"github.com/Code000-211/oath/pkg/oath"
)

// Evaluator executes the closed-form eligible(B, C) decision rule.
type Evaluator struct {
	polEngine  oath.PolicyEngine
	receiptSvc oath.ReceiptService
	handoff    *review.Resolver
}

// NewEvaluator constructs an Evaluator from locked pkg/oath interfaces and a review.Resolver.
func NewEvaluator(polEngine oath.PolicyEngine, receiptSvc oath.ReceiptService, handoff *review.Resolver) *Evaluator {
	if handoff == nil {
		handoff = review.NewResolver(nil)
	}
	return &Evaluator{
		polEngine:  polEngine,
		receiptSvc: receiptSvc,
		handoff:    handoff,
	}
}

// Evaluate computes the deterministic gate decision for B -> C.
// It emits EITHER AdmissionReceipt (strictly when Status == StatusEligible,
// Evaluation == nil) OR GateEvaluation (for every non-eligible status,
// Receipt == nil, never inventing next_inventory).
func (e *Evaluator) Evaluate(in oath.GateInput) *oath.GateOutput {
	if e == nil || e.polEngine == nil || e.receiptSvc == nil || in.Policy == nil {
		return e.buildBlocked(
			in,
			oath.StatusInconclusive,
			oath.ReasonInfraFault,
			false,
			nil,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			nil,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonInfraFault}},
		)
	}

	isLocalAdvisory := in.Mode == oath.ModeLocal && in.Scope == "check"
	existingDigests := collectOutcomeDigests(in.VerifierOutcomes)
	candTree := ""
	manifestDigest := ""
	if in.SourceManifest != nil {
		candTree = in.SourceManifest.TreeOID
		manifestDigest = in.SourceManifest.Digest
	}

	// 1. Staleness checks (R48, R42, R12).
	if in.LiveHeadCommit != "" && in.LiveHeadCommit != in.BaseCommit {
		return e.buildBlocked(
			in,
			oath.StatusStale,
			oath.ReasonHeadAdvanced,
			true,
			nil,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			existingDigests,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonHeadAdvanced, Retryable: true}},
		)
	}
	if in.LiveViewDigest != "" && in.LiveViewDigest != in.View.ViewDigest {
		return e.buildBlocked(
			in,
			oath.StatusStale,
			oath.ReasonAssignmentAdvanced,
			true,
			nil,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			existingDigests,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonAssignmentAdvanced, Retryable: true}},
		)
	}

	// 2. Non-cancellable pre-flight diff classification (R26, R27, R52).
	diffRes, err := e.polEngine.ClassifyDiff(in.Policy, in.Diff, in.SourceManifest)
	if err != nil {
		return e.buildBlocked(
			in,
			oath.StatusInconclusive,
			oath.ReasonInfraFault,
			false,
			nil,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			existingDigests,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonInfraFault}},
		)
	}
	if diffRes != nil && diffRes.Class == oath.ChangeClassPolicyViolation {
		findings := make([]oath.DiagnosticFinding, 0, len(diffRes.ProhibitedFindings))
		for _, f := range diffRes.ProhibitedFindings {
			findings = append(findings, e.receiptSvc.SanitizePeerFinding(f, true))
		}
		if len(findings) == 0 {
			findings = []oath.DiagnosticFinding{{ReasonCode: oath.ReasonPolicyViolation}}
		}
		primary := oath.SafeReasonCode(findings[0].ReasonCode)
		return e.buildBlocked(
			in,
			oath.StatusPolicyViolation,
			primary,
			false,
			diffRes,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			existingDigests,
			nil,
			nil,
			findings,
		)
	}

	// 3. Core unsupported-feature explicit rejections (R31, R35, R40).
	if in.CrossJobImportUsed && (!in.Policy.AllowCrossJobImport || !in.CrossJobProvenanceOK) {
		return e.buildBlocked(
			in,
			oath.StatusPolicyViolation,
			oath.ReasonCrossJobImportUnsupported,
			false,
			diffRes,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			existingDigests,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonCrossJobImportUnsupported}},
		)
	}
	if in.SelectiveReuseUsed && (!in.Policy.AllowSelectiveReuse || !in.SelectiveReuseProven) {
		return e.buildBlocked(
			in,
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			false,
			diffRes,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			existingDigests,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonIncompleteExecution}},
		)
	}

	// 4. Protected assignment & spec handoff (R37-R42).
	handoffRes, err := e.handoff.ResolveHandoff(
		in.Policy,
		in.AssignmentSnapshot,
		in.ParentSpecDigest,
		in.CandidateSpecDigest,
		in.DetachedSpecDigest,
		in.Now,
	)
	if err != nil {
		return e.buildBlocked(
			in,
			oath.StatusInconclusive,
			oath.ReasonAssignmentMissing,
			false,
			diffRes,
			nil,
			in.ParentSpecDigest,
			in.CandidateSpecDigest,
			existingDigests,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonAssignmentMissing}},
		)
	}
	expectedSpec := handoffRes.ExpectedSpecDigest
	actualSpec := handoffRes.ActualSpecDigest
	if handoffRes.Status != oath.StatusEligible {
		f := oath.DiagnosticFinding{
			ReasonCode: oath.SafeReasonCode(handoffRes.ReasonCode),
			Retryable:  handoffRes.Status == oath.StatusStale,
		}
		if handoffRes.Status == oath.StatusPolicyViolation {
			f = e.receiptSvc.SanitizePeerFinding(f, true)
		}
		return e.buildBlocked(
			in,
			handoffRes.Status,
			handoffRes.ReasonCode,
			handoffRes.Status == oath.StatusStale,
			diffRes,
			nil,
			expectedSpec,
			actualSpec,
			existingDigests,
			nil,
			handoffRes.OpenDecisions,
			[]oath.DiagnosticFinding{f},
		)
	}
	approvalRefs := append([]string(nil), handoffRes.ApprovalRefs...)

	// 5. Oracle qualification (R02, R03, R18, R24, P0-15, P1-10).
	if in.Mode == oath.ModeEnforced &&
		in.Policy.HardFloors.OracleIndependence != "" &&
		in.Policy.HardFloors.OracleIndependence != "candidate_self" &&
		len(in.OracleControls) == 0 {
		obs := []oath.OpenObligation{{
			ID:         "oracle-qualification",
			Kind:       "oracle",
			ReasonCode: oath.ReasonOracleNotQualified,
			Detail:     "mode B2 requires at least one qualified oracle control for non-self oracle independence",
		}}
		findings := []oath.DiagnosticFinding{{ReasonCode: oath.ReasonOracleNotQualified}}
		return e.buildBlocked(
			in,
			oath.StatusInconclusive,
			oath.ReasonOracleNotQualified,
			false,
			diffRes,
			nil,
			expectedSpec,
			actualSpec,
			existingDigests,
			obs,
			nil,
			findings,
		)
	}
	if oracleStatus, openObs, findings := validateOracles(in.OracleControls); len(openObs) > 0 {
		primaryReason := oath.ReasonOracleNotQualified
		if len(findings) > 0 {
			primaryReason = oath.SafeReasonCode(findings[0].ReasonCode)
		}
		return e.buildBlocked(
			in,
			oracleStatus,
			primaryReason,
			false,
			diffRes,
			nil,
			expectedSpec,
			actualSpec,
			existingDigests,
			openObs,
			nil,
			findings,
		)
	}

	// 6. Control changes, hard floors & waivers (R01, R04, R43, R47, P0-05, P0-12, P1-01).
	// Always validate waivers against the protected policy in V — never candidate policy.
	diffDigest := ""
	if diffRes != nil {
		diffDigest = diffRes.DiffDigest
	}
	if in.ProposedPolicy != nil {
		if floorFindings := e.polEngine.CheckAssuranceDowngrade(in.Policy.HardFloors, in.ProposedPolicy.HardFloors, in.Policy.HardFloors); len(floorFindings) > 0 {
			sanitized := make([]oath.DiagnosticFinding, 0, len(floorFindings))
			for _, ff := range floorFindings {
				sanitized = append(sanitized, e.receiptSvc.SanitizePeerFinding(oath.DiagnosticFinding{
					ReasonCode: oath.ReasonHardFloorViolation,
					Path:       ff.Path,
				}, true))
			}
			return e.buildBlocked(
				in,
				oath.StatusPolicyViolation,
				oath.ReasonHardFloorViolation,
				false,
				diffRes,
				nil,
				expectedSpec,
				actualSpec,
				existingDigests,
				nil,
				nil,
				sanitized,
			)
		}
	}
	var waiverRefs []string
	if diffRes != nil && diffRes.Class == oath.ChangeClassInconclusive {
		return e.buildBlocked(
			in,
			oath.StatusInconclusive,
			oath.ReasonIncompleteExecution,
			false,
			diffRes,
			nil,
			expectedSpec,
			actualSpec,
			existingDigests,
			nil,
			diffRes.ReviewReasons,
			[]oath.DiagnosticFinding{{ReasonCode: oath.ReasonIncompleteExecution}},
		)
	}
	if diffRes != nil && diffRes.Class == oath.ChangeClassReviewRequired && needsControlWaiver(diffRes, handoffRes.SpecApproved) {
		satisfied, refs, failReason := e.validateControlWaivers(in, candTree, diffDigest, diffRes.ControlPathsTouched, actualSpec)
		if !satisfied {
			openDecs := append([]oath.OpenDecision(nil), diffRes.ReviewReasons...)
			if len(openDecs) == 0 {
				openDecs = []oath.OpenDecision{
					{
						ID:         "control-change-waiver",
						Kind:       "exception",
						Summary:    "control or policy change requires a valid scoped waiver",
						ReasonCode: failReason,
					},
				}
			}
			return e.buildBlocked(
				in,
				oath.StatusReviewRequired,
				failReason,
				false,
				diffRes,
				nil,
				expectedSpec,
				actualSpec,
				existingDigests,
				nil,
				openDecs,
				[]oath.DiagnosticFinding{{ReasonCode: failReason}},
			)
		}
		waiverRefs = refs
	}

	// 7. Verifier outcome validation (R27, R32, R33, R36, R44, R45, R46, P0-03, P0-04, P0-06).
	val := e.validateOutcomes(in, candTree, manifestDigest, expectedSpec, isLocalAdvisory)
	if !val.passed {
		return e.buildBlocked(
			in,
			val.status,
			val.reasonCode,
			false,
			diffRes,
			nil,
			expectedSpec,
			actualSpec,
			existingDigests,
			val.openObligations,
			nil,
			val.findings,
		)
	}

	// 8. Three-step non-demoting inventory reconciliation (R07, R08, R21, R32, R33).
	invRes, err := e.polEngine.ReconcileInventory(oath.InventoryReconcileInput{
		Policy:              in.Policy,
		TargetPlatform:      in.Platform,
		AcceptedInventory:   in.AcceptedInventory,
		SignedRequirements:  in.SignedRequirements,
		AuthorizedRenames:   in.AuthorizedRenames,
		AuthorizedRetires:   in.AuthorizedRetires,
		ApprovedAdditions:   in.ApprovedAdditions,
		ObservedCases:       val.observedCases,
		ObservedByCandidate: val.observedByCandidateOnly && len(val.observedCases) > 0,
	})
	if err != nil {
		// Preserve GateError status/reason rather than flattening to infra_fault (P1-17).
		st := oath.StatusInconclusive
		rc := oath.ReasonInfraFault
		retryable := false
		var ge *oath.GateError
		if errors.As(err, &ge) {
			st = ge.Status
			rc = oath.SafeReasonCode(ge.ReasonCode)
			retryable = ge.Retryable
		}
		return e.buildBlocked(
			in,
			st,
			rc,
			retryable,
			diffRes,
			nil,
			expectedSpec,
			actualSpec,
			existingDigests,
			nil,
			nil,
			[]oath.DiagnosticFinding{{ReasonCode: rc, Retryable: retryable}},
		)
	}
	if !invRes.Passed {
		status, reason, openObs, findings := classifyInventoryFailure(invRes)
		return e.buildBlocked(
			in,
			status,
			reason,
			false,
			diffRes,
			invRes,
			expectedSpec,
			actualSpec,
			existingDigests,
			openObs,
			nil,
			findings,
		)
	}

	// 8b. P1-R1: Enforce per-case AssuranceDimensions against the FULL reconciled
	// ExpectedInventory (which combines AcceptedInventory + SignedRequirements +
	// AuthorizedRenames + ApprovedAdditions + HardFloors).
	if !isLocalAdvisory {
		var downgradeObs []oath.OpenObligation
		var downgradeFindings []oath.DiagnosticFinding
		for _, reqCase := range invRes.ExpectedInventory.Cases {
			if in.Platform != "" && !reqCase.PlatformRule.AppliesTo(in.Platform) {
				continue
			}
			producingOut := val.caseOutcomes[reqCase.ID]
			if producingOut == nil {
				continue
			}
			obsCase := observedAssuranceFromOutcome(producingOut)
			if dd := e.polEngine.CheckAssuranceDowngrade(reqCase.Commitment, obsCase, in.Policy.HardFloors); len(dd) > 0 {
				for _, d := range dd {
					rc := oath.SafeReasonCode(d.ReasonCode)
					downgradeObs = append(downgradeObs, oath.OpenObligation{
						ID:         reqCase.ID,
						Kind:       "assurance",
						ReasonCode: rc,
						Detail:     "reconciled case assurance downgrade: " + d.Path,
					})
					downgradeFindings = append(downgradeFindings, oath.DiagnosticFinding{
						ReasonCode: rc,
						CaseID:     reqCase.ID,
						Path:       d.Path,
					})
				}
			}
		}
		if len(downgradeFindings) > 0 {
			return e.buildBlocked(
				in,
				oath.StatusFailed,
				downgradeFindings[0].ReasonCode,
				false,
				diffRes,
				invRes,
				expectedSpec,
				actualSpec,
				existingDigests,
				downgradeObs,
				nil,
				downgradeFindings,
			)
		}

		// 8c. P2-7 / R32: Verify every ClaimID declared on expected inventory cases is
		// covered by a satisfied CaseClaimLink in the producing verifier outcome.
		var missingClaimObs []oath.OpenObligation
		var missingClaimFindings []oath.DiagnosticFinding
		for _, reqCase := range invRes.ExpectedInventory.Cases {
			if len(reqCase.ClaimIDs) == 0 {
				continue
			}
			if in.Platform != "" && !reqCase.PlatformRule.AppliesTo(in.Platform) {
				continue
			}
			producingOut := val.caseOutcomes[reqCase.ID]
			if producingOut == nil || producingOut.Implementation == nil {
				continue
			}
			satisfiedClaims := make(map[string]bool, len(producingOut.Implementation.CaseClaimLinks))
			for _, link := range producingOut.Implementation.CaseClaimLinks {
				if link.CaseID == reqCase.ID && link.Satisfied && strings.TrimSpace(link.EventID) != "" {
					satisfiedClaims[link.ClaimID] = true
				}
			}
			for _, cid := range reqCase.ClaimIDs {
				trimmed := strings.TrimSpace(cid)
				if trimmed == "" || satisfiedClaims[trimmed] {
					continue
				}
				missingClaimObs = append(missingClaimObs, oath.OpenObligation{
					ID:         trimmed,
					Kind:       "claim",
					ReasonCode: oath.ReasonRequiredCaseMissing,
					Detail:     "expected inventory claim_id not covered by satisfied case_claim_link on " + reqCase.ID,
				})
				missingClaimFindings = append(missingClaimFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonRequiredCaseMissing,
					CaseID:     trimmed,
				})
			}
		}
		if len(missingClaimFindings) > 0 {
			return e.buildBlocked(
				in,
				oath.StatusFailed,
				oath.ReasonRequiredCaseMissing,
				false,
				diffRes,
				invRes,
				expectedSpec,
				actualSpec,
				existingDigests,
				missingClaimObs,
				nil,
				missingClaimFindings,
			)
		}
	}

	// 9. Mode A (ModeLocal) NEVER mints a publishable AdmissionReceipt (P0-16).
	if in.Mode == oath.ModeLocal {
		summary := oath.CLISummary{
			Scope:      in.Scope,
			Mode:       in.Mode,
			Status:     oath.StatusEligible,
			Reason:     oath.ReasonOK,
			Retryable:  false,
			BaseCommit: in.BaseCommit,
			Candidate:  in.CandidateCommit,
			Findings:   val.advisoryFindings,
		}
		return &oath.GateOutput{
			Status:          oath.StatusEligible,
			ExitCode:        oath.ExitCodeForStatus(oath.StatusEligible),
			ReasonCode:      oath.ReasonOK,
			Retryable:       false,
			Receipt:         nil,
			Evaluation:      nil,
			DiffClass:       diffRes,
			InventoryResult: invRes,
			Findings:        val.advisoryFindings,
			CLISummary:      summary,
		}
	}

	// 10. Exact 3-Record emission: ALL conjuncts hold -> AdmissionReceipt only (Evaluation == nil).
	requiredSigners := collectRequiredSigners(in)
	proposedPolicyDigest := in.Policy.Digest
	if in.ProposedPolicyDigest != "" {
		proposedPolicyDigest = in.ProposedPolicyDigest
	} else {
		for _, w := range in.Waivers {
			if w != nil && w.NewPolicyDigest != "" {
				for _, ref := range waiverRefs {
					if ref == w.WaiverID {
						proposedPolicyDigest = w.NewPolicyDigest
						break
					}
				}
			}
		}
	}
	receiptObj := &oath.AdmissionReceipt{
		SchemaVersion:         oath.SchemaVersionAdmission,
		ProjectID:             in.ProjectID,
		TargetRef:             in.TargetRef,
		BaseCommit:            in.BaseCommit,
		CandidateCommit:       in.CandidateCommit,
		CandidateTree:         candTree,
		SourceManifestDigest:  manifestDigest,
		View:                  in.View,
		ActivePolicyDigest:    in.Policy.Digest,
		ProposedPolicyDigest:  proposedPolicyDigest,
		ExpectedSpecDigest:    expectedSpec,
		ActualSpecDigest:      actualSpec,
		TrustEpoch:            in.Policy.TrustEpoch,
		RequiredSigners:       requiredSigners,
		AssignmentSnapshot:    in.AssignmentSnapshot,
		RequiredProfiles:      sortedCopy(in.Policy.RequiredProfiles),
		RequiredVerifiers:     sortedCopy(in.Policy.RequiredVerifiers),
		ExpectedInventory:     invRes.ExpectedInventory,
		ObservedCases:         val.observedCases,
		NextInventory:         invRes.NextInventory,
		SealedGroupIDs:        val.sealedGroupIDs,
		SealedRunIDs:          val.sealedRunIDs,
		DesignEvidenceDigests: val.designDigests,
		ImplEvidenceDigests:   val.implDigests,
		ApprovalRefs:          approvalRefs,
		WaiverRefs:            waiverRefs,
		Status:                oath.StatusEligible,
		IssuedAt:              in.Now,
	}

	summary := oath.CLISummary{
		Scope:      in.Scope,
		Mode:       in.Mode,
		Status:     oath.StatusEligible,
		Reason:     oath.ReasonOK,
		Retryable:  false,
		BaseCommit: in.BaseCommit,
		Candidate:  in.CandidateCommit,
		Findings:   val.advisoryFindings,
	}
	return &oath.GateOutput{
		Status:          oath.StatusEligible,
		ExitCode:        oath.ExitCodeForStatus(oath.StatusEligible),
		ReasonCode:      oath.ReasonOK,
		Retryable:       false,
		Receipt:         receiptObj,
		Evaluation:      nil,
		DiffClass:       diffRes,
		InventoryResult: invRes,
		Findings:        val.advisoryFindings,
		CLISummary:      summary,
	}
}

// needsControlWaiver implements R04 / P1-01: if ONLY SpecPathsTouched changed and
// handoff already approved the spec change, no separate detached Waiver is needed.
func needsControlWaiver(diffRes *oath.DiffClassificationResult, specApproved bool) bool {
	if diffRes == nil {
		return false
	}
	if len(diffRes.ControlPathsTouched) > 0 {
		return true
	}
	if !specApproved {
		return true
	}
	for _, r := range diffRes.ReviewReasons {
		if r.ReasonCode != oath.ReasonSpecUnapprovedEdit && r.ReasonCode != oath.ReasonAssignmentPending {
			return true
		}
	}
	return false
}

func (e *Evaluator) validateControlWaivers(in oath.GateInput, treeDigest, diffDigest string, touchedControls []string, actualSpec string) (bool, []string, string) {
	failReason := oath.ReasonControlChangeUnapproved
	var validRefs []string
	for _, w := range in.Waivers {
		if w == nil {
			continue
		}
		if in.ConsumedWaiverIDs[w.WaiverID] {
			failReason = oath.ReasonWaiverAlreadyConsumed
			continue
		}
		// P0-R4: Fail closed if cryptographically verified waiver signers are missing.
		if len(in.VerifiedWaiverSigners[w.WaiverID]) == 0 {
			failReason = oath.ReasonWaiverInvalid
			continue
		}
		// Enforce full cryptographic signer + quorum + policy/spec digest binding (P0-12, P0-R4).
		if err := receipt.ValidateWaiverCryptoContext(
			w,
			in.Policy,
			in.BaseCommit,
			in.CandidateCommit,
			treeDigest,
			diffDigest,
			in.ParentSpecDigest,
			actualSpec,
			in.ProposedPolicyDigest,
			in.VerifiedWaiverSigners[w.WaiverID],
			in.Now,
		); err != nil {
			var ge *oath.GateError
			if errors.As(err, &ge) {
				failReason = oath.SafeReasonCode(ge.ReasonCode)
			} else {
				failReason = oath.ReasonWaiverInvalid
			}
			continue
		}
		// Also honor any injected ReceiptService.ValidateWaiver check (e.g. contract/unit tests).
		if err := e.receiptSvc.ValidateWaiver(w, in.Policy, in.BaseCommit, in.CandidateCommit, treeDigest, diffDigest, in.Now); err != nil {
			var ge *oath.GateError
			if errors.As(err, &ge) {
				failReason = oath.SafeReasonCode(ge.ReasonCode)
			} else {
				failReason = oath.ReasonWaiverInvalid
			}
			continue
		}
		if !coversControls(w.AffectedControls, touchedControls) {
			failReason = oath.ReasonWaiverInvalid
			continue
		}
		validRefs = append(validRefs, w.WaiverID)
	}
	if len(validRefs) > 0 {
		sort.Strings(validRefs)
		return true, validRefs, oath.ReasonOK
	}
	return false, nil, failReason
}

// coversControls verifies that every touched control path is explicitly covered
// by allowed. Empty allowed with non-empty touched returns false, and wildcard
// "*" is strictly prohibited (P0-05). Comparisons are case-insensitive.
func coversControls(allowed, touched []string) bool {
	if len(touched) == 0 {
		return true
	}
	if len(allowed) == 0 {
		return false
	}
	set := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		norm := strings.ToLower(strings.TrimSpace(a))
		if norm == "" || norm == "*" || norm == "all" || norm == "any" || norm == "generic" {
			continue
		}
		set[norm] = true
	}
	for _, t := range touched {
		if !set[strings.ToLower(strings.TrimSpace(t))] {
			return false
		}
	}
	return true
}

// validateOracles delegates directly to runner.QualifyOracle and preserves
// StatusInconclusive vs StatusFailed (P1-10).
func validateOracles(controls []oath.OracleControl) (oath.GateStatus, []oath.OpenObligation, []oath.DiagnosticFinding) {
	var obs []oath.OpenObligation
	var findings []oath.DiagnosticFinding
	overall := oath.StatusEligible
	for _, oc := range controls {
		st, rc, err := runner.QualifyOracle(oc)
		if err != nil || st != oath.StatusEligible {
			safeRC := oath.SafeReasonCode(rc)
			detail := ""
			if err != nil {
				detail = err.Error()
			}
			obs = append(obs, oath.OpenObligation{
				ID:         oc.OracleID,
				Kind:       "oracle",
				ReasonCode: safeRC,
				Detail:     detail,
			})
			findings = append(findings, oath.DiagnosticFinding{
				ReasonCode: safeRC,
				CaseID:     oc.OracleID,
			})
			if overall == oath.StatusEligible || statusPriority(st) > statusPriority(overall) {
				overall = st
			}
		}
	}
	return overall, obs, findings
}

type outcomeValidationResult struct {
	passed                  bool
	status                  oath.GateStatus
	reasonCode              string
	openObligations         []oath.OpenObligation
	findings                []oath.DiagnosticFinding
	advisoryFindings        []oath.DiagnosticFinding
	observedCases           []oath.ObservedCase
	caseOutcomes            map[string]*oath.VerifierOutcome
	observedByCandidateOnly bool
	sealedGroupIDs          []string
	sealedRunIDs            []string
	designDigests           []string
	implDigests             []string
}

func (e *Evaluator) validateOutcomes(in oath.GateInput, candTree, manifestDigest, expectedSpec string, isLocalAdvisory bool) outcomeValidationResult {
	res := outcomeValidationResult{
		passed:                  true,
		caseOutcomes:            make(map[string]*oath.VerifierOutcome),
		observedByCandidateOnly: true,
	}
	hasConflict := false

	fail := func(status oath.GateStatus, reason, id, detail string, hide bool) {
		reason = oath.SafeReasonCode(reason)
		f := oath.DiagnosticFinding{ReasonCode: reason, CaseID: id}
		if hide || status == oath.StatusPolicyViolation {
			f = e.receiptSvc.SanitizePeerFinding(f, true)
		}
		res.findings = append(res.findings, f)
		res.openObligations = append(res.openObligations, oath.OpenObligation{
			ID:         id,
			Kind:       "outcome",
			ReasonCode: reason,
			Detail:     detail,
		})
		// Never let StatusFailed overwrite an authoritative conflict (P1-24);
		// only StatusPolicyViolation supersedes conflict for disclosure.
		if hasConflict && status != oath.StatusPolicyViolation {
			return
		}
		if res.passed || statusPriority(status) > statusPriority(res.status) {
			res.passed = false
			res.status = status
			res.reasonCode = reason
		}
	}

	failConflict := func(id, detail string) {
		reason := oath.ReasonAuthoritativeConflict
		res.findings = append(res.findings, oath.DiagnosticFinding{ReasonCode: reason, CaseID: id})
		res.openObligations = append(res.openObligations, oath.OpenObligation{
			ID:         id,
			Kind:       "outcome",
			ReasonCode: reason,
			Detail:     detail,
		})
		hasConflict = true
		// Authoritative conflicts must block symmetrically in either arrival order (R44),
		// while preserving policy_violation precedence for disclosure (§5).
		if res.passed || res.status != oath.StatusPolicyViolation {
			res.passed = false
			res.status = oath.StatusInconclusive
			res.reasonCode = reason
		}
	}

	// Require non-empty active policy digest (P0-04 fail closed).
	if strings.TrimSpace(in.Policy.Digest) == "" {
		fail(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "policy", "missing active policy digest", true)
		return res
	}

	coveredImplProfiles := make(map[string]bool)
	coveredImplVerifiers := make(map[string]bool)
	designProfiles := make(map[string]bool)
	designVerifiers := make(map[string]bool)
	validImplWithCases := false

	type groupKey struct {
		kind     oath.SubjectKind
		profile  string
		verifier string
		group    string
	}
	seenGroupVerdict := make(map[groupKey]oath.DomainVerdict)
	seenRunDigest := make(map[string]string)
	seenCaseStatus := make(map[string]oath.CaseOutcomeStatus)

	groupSet := make(map[string]bool)
	runSet := make(map[string]bool)
	designSet := make(map[string]bool)
	implSet := make(map[string]bool)

	for _, o := range in.VerifierOutcomes {
		if o == nil {
			fail(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, "nil-outcome", "verifier outcome is nil", false)
			continue
		}
		id := o.RunID
		if id == "" {
			id = o.VerifierID
		}

		// Authoritative contradiction check across group verdicts and duplicate run_ids (R44).
		if o.RunID != "" && o.ManifestDigest != "" {
			if prevDigest, ok := seenRunDigest[o.RunID]; ok && prevDigest != o.ManifestDigest {
				failConflict(id, "conflicting manifest digests for same run_id")
				continue
			}
			seenRunDigest[o.RunID] = o.ManifestDigest
		}
		gk := groupKey{kind: o.SubjectKind, profile: o.Profile, verifier: o.VerifierID, group: o.Group}
		if prev, ok := seenGroupVerdict[gk]; ok && prev != o.DomainVerdict {
			failConflict(id, "conflicting authoritative verdicts for same group")
			continue
		}
		seenGroupVerdict[gk] = o.DomainVerdict

		// Shared mandatory signed header checks (R36, R45, R46).
		if o.SchemaVersion != oath.SchemaVersionVerifierOutcome {
			fail(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, id, "unsupported verifier outcome schema", true)
			continue
		}
		if in.ProjectID != "" && o.ProjectID != in.ProjectID {
			fail(oath.StatusFailed, oath.ReasonObservableInputsMismatch, id, "outcome project_id mismatch", false)
			continue
		}
		if o.Salt != in.Policy.Salt {
			fail(oath.StatusFailed, oath.ReasonSaltMismatch, id, "verifier outcome salt mismatch", false)
			continue
		}
		if o.PolicyDigest != in.Policy.Digest {
			fail(oath.StatusStale, oath.ReasonAssignmentAdvanced, id, "verifier outcome policy_digest mismatch", false)
			continue
		}
		if o.TrustEpoch != in.Policy.TrustEpoch {
			fail(oath.StatusStale, oath.ReasonAssignmentAdvanced, id, "verifier outcome trust_epoch mismatch", false)
			continue
		}
		if o.ObservableInputsDigest == "" {
			fail(oath.StatusFailed, oath.ReasonObservableInputsMismatch, id, "missing observable_inputs_digest", false)
			continue
		}
		if in.ExpectedObservableDigest != "" && o.ObservableInputsDigest != in.ExpectedObservableDigest {
			fail(oath.StatusFailed, oath.ReasonObservableInputsMismatch, id, "observable_inputs_digest mismatch", false)
			continue
		}
		if expectedSpec != "" && o.SpecIdentity != expectedSpec {
			fail(oath.StatusFailed, oath.ReasonSpecMismatch, id, "verifier outcome spec_identity mismatch", false)
			continue
		}
		if in.Platform != "" && o.Platform != in.Platform {
			fail(oath.StatusFailed, oath.ReasonObservableInputsMismatch, id, "verifier outcome platform mismatch", false)
			continue
		}
		if !o.IndependentObserver {
			fail(oath.StatusInconclusive, oath.ReasonMissingIndependentObserver, id, "outcome lacks independent observer", false)
			continue
		}

		// Signer role check (R46): must be verified non-revoked verifier or publisher (NOT agent).
		signer, ok := in.VerifiedSigners[o.RunID]
		if !ok || signer.Revoked {
			fail(oath.StatusInconclusive, oath.ReasonInvalidSignatureOrSchema, id, "missing or revoked outcome signer", false)
			continue
		}
		if signer.Role != "verifier" && signer.Role != "publisher" {
			fail(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, id, "unauthorized signer role", true)
			continue
		}

		// Explicit nullable execution_error check (R36, R46).
		if !o.ExecutionError.Present {
			fail(oath.StatusPolicyViolation, oath.ReasonMissingExecutionErrorField, id, "missing execution_error field", true)
			continue
		}
		if !o.ExecutionError.IsExplicitNull() {
			fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, id, "non-null execution_error", false)
			continue
		}

		// Completeness and domain verdict check (R36, R46).
		if !o.Complete {
			fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, id, "incomplete verifier execution", false)
			continue
		}
		if o.DomainVerdict != oath.VerdictPass {
			if o.DomainVerdict == oath.VerdictFail {
				fail(oath.StatusFailed, oath.ReasonRequiredCaseFailed, id, "verifier domain verdict failed", false)
			} else {
				fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, id, "verifier domain verdict not pass", false)
			}
			continue
		}

		// Verified isolation tier & properties (R07, R46).
		propsOK := !in.Policy.HardFloors.RequireVerifiedTier2 || o.ActualIsolationProps.VerifiedTier2()
		if in.Policy.HardFloors.MinIsolationTier >= oath.Tier3 {
			propsOK = propsOK && o.ActualIsolationProps.VerifiedTier3()
		}
		isolationOK := o.ActualIsolationTier >= in.Policy.HardFloors.MinIsolationTier && propsOK
		if !isolationOK {
			if isLocalAdvisory {
				res.advisoryFindings = append(res.advisoryFindings, oath.DiagnosticFinding{
					ReasonCode: oath.ReasonUnverifiedIsolation,
					CaseID:     id,
				})
			} else {
				fail(oath.StatusInconclusive, oath.ReasonUnverifiedIsolation, id, "verified isolation floor not satisfied", false)
				continue
			}
		}

		// Subject-kind-specific checks (R32, R33, R36, R45, P0-03, P0-04, Freeze-Review §2B).
		switch o.SubjectKind {
		case oath.SubjectKindDesign:
			if o.Design == nil {
				fail(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, id, "design outcome missing design payload", true)
				continue
			}
			designProfiles[o.Profile] = true
			designVerifiers[o.VerifierID] = true
			if o.ManifestDigest != "" {
				designSet[o.ManifestDigest] = true
			} else if o.RunID != "" {
				designSet[o.RunID] = true
			}

		case oath.SubjectKindImplementation:
			if o.Implementation == nil {
				fail(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, id, "implementation outcome missing implementation payload", true)
				continue
			}
			if o.Implementation.ProducingCommit != in.CandidateCommit {
				fail(oath.StatusFailed, oath.ReasonObservableInputsMismatch, id, "producing_commit does not match candidate_commit", false)
				continue
			}
			if candTree != "" && o.Implementation.CandidateTree != candTree {
				fail(oath.StatusFailed, oath.ReasonObservableInputsMismatch, id, "candidate_tree does not match source manifest tree_oid", false)
				continue
			}
			if manifestDigest == "" || o.ManifestDigest != manifestDigest || o.Implementation.SourceManifest.Digest == "" || o.Implementation.SourceManifest.Digest != manifestDigest {
				fail(oath.StatusFailed, oath.ReasonObservableInputsMismatch, id, "manifest_digest or source_manifest.digest mismatch", false)
				continue
			}
			// R33 & P0-R1: pre-declared ExpectedScope must be non-empty (after trimming)
			// and complete in BOTH directions: Observed ⊆ ExpectedScope AND ExpectedScope ⊆ Observed!
			if len(o.Implementation.ExpectedScope) == 0 {
				fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, id, "missing pre-declared expected_scope", false)
				continue
			}
			scopeSet := make(map[string]bool, len(o.Implementation.ExpectedScope))
			var orderedScope []string
			for _, sc := range o.Implementation.ExpectedScope {
				if trimmed := strings.TrimSpace(sc); trimmed != "" {
					if !scopeSet[trimmed] {
						scopeSet[trimmed] = true
						orderedScope = append(orderedScope, trimmed)
					}
				}
			}
			if len(scopeSet) == 0 {
				fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, id, "empty whitespace-only expected_scope", false)
				continue
			}
			observedIDs := make(map[string]bool, len(o.Implementation.ObservedCases))
			observedPkgs := make(map[string]bool)
			scopeUncovered := false
			for _, oc := range o.Implementation.ObservedCases {
				observedIDs[oc.ID] = true
				if oc.Package != "" {
					observedPkgs[oc.Package] = true
				}
				if !scopeSet[oc.ID] && (oc.Package == "" || !scopeSet[oc.Package]) {
					fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, oc.ID, "observed case not covered by expected_scope", false)
					scopeUncovered = true
					break
				}
			}
			if scopeUncovered {
				continue
			}
			// Enforce ExpectedScope ⊆ Observed (P0-R1): every declared case/partition must be observed
			// unless explicitly platform-excluded or retired!
			scopeMissing := false
			for _, sc := range orderedScope {
				if observedIDs[sc] || observedPkgs[sc] {
					continue
				}
				if in.Platform != "" && in.Policy != nil && in.Policy.PreDeclaredPlatformMap != nil {
					if rule, ok := in.Policy.PreDeclaredPlatformMap[sc]; ok && !rule.AppliesTo(in.Platform) {
						continue
					}
				}
				if _, retired := in.AuthorizedRetires[sc]; retired {
					continue
				}
				fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, sc, "pre-declared expected_scope entry missing from observed_cases", false)
				scopeMissing = true
				break
			}
			if scopeMissing {
				continue
			}
			// R32: every CaseClaimLink must be Satisfied with a non-empty EventID.
			claimFailed := false
			for _, link := range o.Implementation.CaseClaimLinks {
				if !link.Satisfied || strings.TrimSpace(link.EventID) == "" {
					linkID := link.ClaimID
					if linkID == "" {
						linkID = link.CaseID
					}
					fail(oath.StatusFailed, oath.ReasonRequiredCaseFailed, linkID, "unsatisfied or unlinked case_claim_link", false)
					claimFailed = true
					break
				}
			}
			if claimFailed {
				continue
			}
			// P0-03 & P1-R2: Check HardFloors via CheckAssuranceDowngrade (per-case commitments
			// are checked in Step 8b against the full reconciled ExpectedInventory!).
			if !isLocalAdvisory {
				obsFloor := observedAssuranceFromOutcome(o)
				if dd := e.polEngine.CheckAssuranceDowngrade(in.Policy.HardFloors, obsFloor, in.Policy.HardFloors); len(dd) > 0 {
					for _, d := range dd {
						fail(oath.StatusFailed, d.ReasonCode, id, "assurance dimension violation: "+d.Path, false)
					}
					continue
				}
			}

			// Check per-case authoritative contradiction across runs (R44).
			conflictFound := false
			for _, oc := range o.Implementation.ObservedCases {
				if prev, exists := seenCaseStatus[oc.ID]; exists && isContradictoryCaseStatus(prev, oc.Status) {
					failConflict(oc.ID, "conflicting authoritative case verdicts")
					conflictFound = true
					break
				}
				seenCaseStatus[oc.ID] = oc.Status
				res.caseOutcomes[oc.ID] = o
			}
			if conflictFound {
				continue
			}

			if len(o.Implementation.ObservedCases) > 0 {
				validImplWithCases = true
			}
			coveredImplProfiles[o.Profile] = true
			coveredImplVerifiers[o.VerifierID] = true
			res.observedByCandidateOnly = false
			res.observedCases = append(res.observedCases, o.Implementation.ObservedCases...)
			if o.ManifestDigest != "" {
				implSet[o.ManifestDigest] = true
			} else if o.RunID != "" {
				implSet[o.RunID] = true
			}

		default:
			fail(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, id, "unknown subject_kind", true)
			continue
		}

		if o.Group != "" {
			groupSet[o.Group] = true
		}
		if o.RunID != "" {
			runSet[o.RunID] = true
		}
	}

	// Required profiles must be covered by valid IMPLEMENTATION outcomes (R36).
	for _, prof := range in.Policy.RequiredProfiles {
		if !coveredImplProfiles[prof] {
			if designProfiles[prof] {
				fail(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, prof, "design outcome cannot satisfy implementation profile", true)
			} else {
				fail(oath.StatusInconclusive, oath.ReasonIncompleteExecution, prof, "missing required implementation profile", false)
			}
		}
	}

	// Required verifiers must be covered by valid IMPLEMENTATION outcomes (R36).
	for _, ver := range in.Policy.RequiredVerifiers {
		if !coveredImplVerifiers[ver] {
			if designVerifiers[ver] {
				fail(oath.StatusPolicyViolation, oath.ReasonSubjectKindMismatch, ver, "design outcome cannot satisfy implementation verifier", true)
			} else {
				fail(oath.StatusInconclusive, oath.ReasonMissingIndependentObserver, ver, "missing required verifier", false)
			}
		}
	}

	// P0-06: Zero-outcome / zero-test suite can NEVER pass as eligible.
	if !validImplWithCases && res.passed {
		fail(oath.StatusFailed, oath.ReasonZeroTestSuite, "outcomes", "at least one valid implementation outcome with observed cases is required", false)
	}

	res.sealedGroupIDs = sortedSetKeys(groupSet)
	res.sealedRunIDs = sortedSetKeys(runSet)
	res.designDigests = sortedSetKeys(designSet)
	res.implDigests = sortedSetKeys(implSet)
	return res
}

func observedAssuranceFromOutcome(o *oath.VerifierOutcome) oath.AssuranceDimensions {
	var checkers []string
	if strings.TrimSpace(o.CheckerID) != "" {
		checkers = []string{o.CheckerID}
	}
	// P1-R2: Populate CoverageMode, ToolchainConstraint, and ProofFormat strictly from
	// the outcome's own attested fields — NEVER echo target commitment fields!
	coverageMode := strings.TrimSpace(o.CoverageMode)
	if coverageMode == "" && o.Complete && o.Implementation != nil && len(o.Implementation.ExpectedScope) > 0 && o.EvidenceKind == "go_test_json" {
		coverageMode = "enumerated"
	}
	return oath.AssuranceDimensions{
		MinIsolationTier:     o.ActualIsolationTier,
		RequireVerifiedTier2: o.ActualIsolationProps.VerifiedTier2(),
		OracleIndependence:   o.OracleIndependence,
		EvidenceKind:         o.EvidenceKind,
		CoverageMode:         coverageMode,
		MinBound:             o.Bounds,
		ReplayRequired:       o.ReplayStatus == "replayed",
		AllowedAssumptions:   o.ObservedAssumptions,
		AllowedAxioms:        o.ObservedAxioms,
		QualifiedCheckers:    checkers,
		ToolchainConstraint:  strings.TrimSpace(o.ToolchainConstraint),
		ProofFormat:          strings.TrimSpace(o.ProofFormat),
		ProvenanceRequired:   o.VerifierBinaryDigest != "" && o.CheckerDigest != "" && o.InvocationDigest != "" && o.EnvironmentDigest != "",
		FreshnessRequired:    o.Salt != "" && o.ObservableInputsDigest != "" && o.DependencyManifestDigest != "",
		RawDigestsRequired:   o.ManifestDigest != "" && (o.Implementation == nil || (o.Implementation.SourceManifest.Digest != "" && o.Implementation.TestedObjectDigest != "")),
	}
}

func isContradictoryCaseStatus(a, b oath.CaseOutcomeStatus) bool {
	contradictsPass := func(s oath.CaseOutcomeStatus) bool {
		return s == oath.CaseFail || s == oath.CaseBuildFail || s == oath.CaseXPass || s == oath.CaseSkip || s == oath.CaseXFail
	}
	return (a == oath.CasePass && contradictsPass(b)) || (b == oath.CasePass && contradictsPass(a))
}

func classifyInventoryFailure(inv *oath.InventoryReconcileResult) (oath.GateStatus, string, []oath.OpenObligation, []oath.DiagnosticFinding) {
	var obs []oath.OpenObligation
	var findings []oath.DiagnosticFinding
	status := oath.StatusFailed
	reason := ""

	setPrimary := func(s oath.GateStatus, r string) {
		if reason == "" {
			status = s
			reason = r
		}
	}

	for _, d := range inv.DowngradeReasons {
		setPrimary(oath.StatusFailed, oath.ReasonAssuranceDowngrade)
		obs = append(obs, oath.OpenObligation{ID: d.CaseID, Kind: "assurance", ReasonCode: oath.SafeReasonCode(d.ReasonCode)})
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.SafeReasonCode(d.ReasonCode), CaseID: d.CaseID, Path: d.Path})
	}
	for _, id := range inv.DuplicateCases {
		setPrimary(oath.StatusFailed, oath.ReasonDuplicateTerminalEvent)
		obs = append(obs, oath.OpenObligation{ID: id, Kind: "case", ReasonCode: oath.ReasonDuplicateTerminalEvent})
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonDuplicateTerminalEvent, CaseID: id})
	}
	for _, id := range inv.IncompleteCases {
		setPrimary(oath.StatusInconclusive, oath.ReasonIncompleteExecution)
		obs = append(obs, oath.OpenObligation{ID: id, Kind: "case", ReasonCode: oath.ReasonIncompleteExecution})
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonIncompleteExecution, CaseID: id})
	}
	for _, id := range inv.FailedCases {
		setPrimary(oath.StatusFailed, oath.ReasonRequiredCaseFailed)
		obs = append(obs, oath.OpenObligation{ID: id, Kind: "case", ReasonCode: oath.ReasonRequiredCaseFailed})
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonRequiredCaseFailed, CaseID: id})
	}
	for _, id := range inv.SkippedCases {
		setPrimary(oath.StatusFailed, oath.ReasonRequiredCaseSkipped)
		obs = append(obs, oath.OpenObligation{ID: id, Kind: "case", ReasonCode: oath.ReasonRequiredCaseSkipped})
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonRequiredCaseSkipped, CaseID: id})
	}
	for _, id := range inv.MissingCases {
		setPrimary(oath.StatusFailed, oath.ReasonRequiredCaseMissing)
		obs = append(obs, oath.OpenObligation{ID: id, Kind: "case", ReasonCode: oath.ReasonRequiredCaseMissing})
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonRequiredCaseMissing, CaseID: id})
	}
	for _, id := range inv.UnclassifiedCases {
		setPrimary(oath.StatusFailed, oath.ReasonUnclassifiedCase)
		obs = append(obs, oath.OpenObligation{ID: id, Kind: "case", ReasonCode: oath.ReasonUnclassifiedCase})
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: oath.ReasonUnclassifiedCase, CaseID: id})
	}
	if reason == "" {
		reason = oath.ReasonRequiredCaseMissing
		findings = append(findings, oath.DiagnosticFinding{ReasonCode: reason})
	}
	return status, reason, obs, findings
}

func (e *Evaluator) buildBlocked(
	in oath.GateInput,
	status oath.GateStatus,
	reason string,
	retryable bool,
	diffRes *oath.DiffClassificationResult,
	invRes *oath.InventoryReconcileResult,
	expectedSpec string,
	actualSpec string,
	existingDigests []string,
	openObs []oath.OpenObligation,
	openDecs []oath.OpenDecision,
	findings []oath.DiagnosticFinding,
) *oath.GateOutput {
	safeReason := oath.SafeReasonCode(reason)
	sanitized := make([]oath.DiagnosticFinding, 0, len(findings))
	hidden := status == oath.StatusPolicyViolation
	for _, f := range findings {
		if e != nil && e.receiptSvc != nil {
			sanitized = append(sanitized, e.receiptSvc.SanitizePeerFinding(f, hidden))
		} else {
			sanitized = append(sanitized, oath.DiagnosticFinding{
				ReasonCode: oath.SafeReasonCode(f.ReasonCode),
				CaseID:     f.CaseID,
				Retryable:  f.Retryable,
			})
		}
	}

	candTree := ""
	if in.SourceManifest != nil {
		candTree = in.SourceManifest.TreeOID
	}
	activePolicyDigest := ""
	if in.Policy != nil {
		activePolicyDigest = in.Policy.Digest
	}

	evalIDRaw := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s",
		in.ProjectID, in.TargetRef, in.BaseCommit, in.CandidateCommit, status, safeReason, in.Now.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"))
	sum := sha256.Sum256([]byte(evalIDRaw))
	evalID := "eval-" + hex.EncodeToString(sum[:12])

	eval := &oath.GateEvaluation{
		SchemaVersion:          oath.SchemaVersionGateEvaluation,
		EvalID:                 evalID,
		ProjectID:              in.ProjectID,
		TargetRef:              in.TargetRef,
		BaseCommit:             in.BaseCommit,
		CandidateCommit:        in.CandidateCommit,
		CandidateTree:          candTree,
		View:                   in.View,
		Status:                 status,
		ReasonCode:             safeReason,
		Retryable:              retryable,
		ActivePolicyDigest:     activePolicyDigest,
		ExpectedSpecDigest:     expectedSpec,
		ActualSpecDigest:       actualSpec,
		ExistingOutcomeDigests: existingDigests,
		OpenObligations:        openObs,
		OpenDecisions:          openDecs,
		Findings:               sanitized,
		EvaluatedAt:            in.Now,
	}

	caseID := ""
	if len(sanitized) > 0 {
		caseID = sanitized[0].CaseID
	}
	summary := oath.CLISummary{
		Scope:      in.Scope,
		Mode:       in.Mode,
		Status:     status,
		Reason:     safeReason,
		CaseID:     caseID,
		Retryable:  retryable,
		BaseCommit: in.BaseCommit,
		Candidate:  in.CandidateCommit,
		OpenCount:  len(openObs) + len(openDecs),
		Findings:   sanitized,
	}

	return &oath.GateOutput{
		Status:          status,
		ExitCode:        oath.ExitCodeForStatus(status),
		ReasonCode:      safeReason,
		Retryable:       retryable,
		Receipt:         nil,
		Evaluation:      eval,
		DiffClass:       diffRes,
		InventoryResult: invRes,
		Findings:        sanitized,
		CLISummary:      summary,
	}
}

func collectOutcomeDigests(outcomes []*oath.VerifierOutcome) []string {
	set := make(map[string]bool)
	for _, o := range outcomes {
		if o == nil {
			continue
		}
		if o.ManifestDigest != "" {
			set[o.ManifestDigest] = true
		} else if o.RunID != "" {
			set[o.RunID] = true
		}
	}
	return sortedSetKeys(set)
}

func collectRequiredSigners(in oath.GateInput) []string {
	// Prefer configured required signers from protected view V (P1-24).
	if len(in.ConfiguredRequiredSigners) > 0 {
		set := make(map[string]bool, len(in.ConfiguredRequiredSigners))
		for _, s := range in.ConfiguredRequiredSigners {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				set[trimmed] = true
			}
		}
		return sortedSetKeys(set)
	}
	set := make(map[string]bool)
	for _, s := range in.VerifiedSigners {
		if s.Principal != "" && !s.Revoked {
			set[s.Principal] = true
		}
	}
	return sortedSetKeys(set)
}

func sortedSetKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	sort.Strings(out)
	return out
}

func statusPriority(s oath.GateStatus) int {
	switch s {
	case oath.StatusPolicyViolation:
		return 5
	case oath.StatusStale:
		return 4
	case oath.StatusFailed:
		return 3
	case oath.StatusInconclusive:
		return 2
	case oath.StatusReviewRequired:
		return 1
	default:
		return 0
	}
}
