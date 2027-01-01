package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Code000-211/oath/internal/gitplumb"
	"github.com/Code000-211/oath/internal/policy"
	"github.com/Code000-211/oath/internal/receipt"
	"github.com/Code000-211/oath/pkg/oath"
)

type waiveSummary struct {
	Scope     string              `json:"scope"`
	Mode      oath.DeploymentMode `json:"mode"`
	Status    oath.GateStatus     `json:"status"`
	Reason    string              `json:"reason"`
	Retryable bool                `json:"retryable"`
	WaiverID  string              `json:"waiver_id,omitempty"`
	Signer    string              `json:"signer,omitempty"`
	OutPath   string              `json:"out_path,omitempty"`
}

func cmdWaive(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("waive", flag.ContinueOnError)
	fs.SetOutput(stderr)

	jsonOut := fs.Bool("json", false, "emit single bounded JSON object on stdout")
	quiet := fs.Bool("quiet", false, "suppress non-essential diagnostic logs")
	verifyPath := fs.String("verify", "", "path to DSSE-signed Waiver envelope JSON to verify")
	create := fs.Bool("create", false, "create and sign a detached scoped Waiver DSSE envelope")
	keySpec := fs.String("key", "", "ed25519 private key path (PKCS#8 PEM or hex) or hex string")
	keyID := fs.String("key-id", "", "optional SSHSIG key ID")
	outPath := fs.String("out", "", "output path for signed Waiver DSSE envelope")
	repoDir := fs.String("repo", "", "optional Git repository for protected allowed_signers/policy")
	signersPath := fs.String("allowed-signers", "", "OpenSSH allowed_signers path")
	policyPath := fs.String("policy", "", "policy JSON path for scope/floor validation")

	waiverID := fs.String("waiver-id", "", "unique waiver identifier")
	projectID := fs.String("project", "", "project identifier")
	targetRef := fs.String("ref", defaultTargetRef, "target protected ref")
	baseOID := fs.String("base", "", "exact base commit OID B")
	candOID := fs.String("candidate", "", "exact candidate commit OID C")
	treeOID := fs.String("tree", "", "exact candidate tree OID T")
	diffDigest := fs.String("diff", "", "exact diff digest")
	oldPolicy := fs.String("old-policy", "", "old policy digest")
	newPolicy := fs.String("new-policy", "", "new policy digest")
	oldSpec := fs.String("old-spec", "", "old spec digest")
	newSpec := fs.String("new-spec", "", "new spec digest")
	permittedChange := fs.String("permitted-change", "", "specific permitted change")
	reasonText := fs.String("reason", "", "human rationale for waiver")
	signerID := fs.String("signer-id", "", "signer identifier")
	signerRole := fs.String("signer-role", "maintainer", "signer role (maintainer|publisher)")
	personalProofRef := fs.String("personal-proof-ref", "", "personal signature proof reference")
	expiresStr := fs.String("expires", "", "RFC 3339 expiration timestamp")
	oneUse := fs.Bool("one-use", true, "mark waiver as single-use")

	var affectedControls stringListFlag
	var affectedCases stringListFlag
	var quorumSigners stringListFlag
	fs.Var(&affectedControls, "affected-control", "affected control path (repeatable)")
	fs.Var(&affectedCases, "affected-case", "affected case ID (repeatable)")
	fs.Var(&quorumSigners, "quorum-signer", "quorum signer ID (repeatable)")

	if err := fs.Parse(args); err != nil {
		return int(oath.ExitIncomplete)
	}

	if (*verifyPath == "") == !*create {
		logDiag(stderr, *quiet, "specify exactly one of --verify <file> or --create")
		return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
			Scope:  "waive",
			Mode:   oath.ModeObserve,
			Status: oath.StatusInconclusive,
			Reason: oath.ReasonInvalidSignatureOrSchema,
		})
	}

	receiptSvc := receipt.NewService()
	polEngine := policy.NewEngine()
	now := time.Now().UTC()

	var pol *oath.Policy
	if *policyPath != "" {
		rawPol, err := readFileBounded(*policyPath, maxInputFileBytes)
		if err != nil {
			logDiag(stderr, *quiet, "read --policy %q: %v", *policyPath, err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		pol, err = polEngine.ParsePolicy(rawPol)
		if err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "parse --policy %q: %v", *policyPath, err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: st,
				Reason: rc,
			})
		}
	}

	if *verifyPath != "" {
		var gp *gitplumb.Client
		if *repoDir != "" {
			if c, err := gitplumb.New(*repoDir); err == nil {
				gp = c
			}
		}
		allowed, err := loadAllowedSigners(context.Background(), gp, *baseOID, *signersPath, oath.ModeObserve)
		if err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
			logDiag(stderr, *quiet, "load allowed_signers: %v", err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: st,
				Reason: rc,
			})
		}
		if len(allowed) == 0 {
			logDiag(stderr, *quiet, "no allowed_signers available to verify waiver")
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		env, err := loadDSSEEnvelopeFile(*verifyPath)
		if err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
			logDiag(stderr, *quiet, "load waiver envelope: %v", err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: st,
				Reason: rc,
			})
		}
		minQuorum := 1
		if pol != nil && int(pol.RequiredReviewQuorum) > minQuorum {
			minQuorum = int(pol.RequiredReviewQuorum)
		}
		waiverRoles := []string{"maintainer", "publisher", "owner", "security"}
		stmt, signers, err := receipt.VerifyEnvelopeQuorum(env, oath.SSHSIGNamespaceWaiver, allowed, waiverRoles, minQuorum, now)
		if err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
			logDiag(stderr, *quiet, "verify waiver envelope: %v", err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: st,
				Reason: rc,
			})
		}
		if stmt.PredicateType != oath.PredicateTypeWaiver {
			logDiag(stderr, *quiet, "unexpected waiver predicateType %q", stmt.PredicateType)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: oath.StatusPolicyViolation,
				Reason: oath.ReasonWaiverInvalid,
			})
		}
		predSum := sha256.Sum256(stmt.Predicate)
		if !statementHasSubjectSHA256(stmt, hex.EncodeToString(predSum[:])) {
			logDiag(stderr, *quiet, "waiver envelope subject does not bind waiver payload digest")
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: oath.StatusPolicyViolation,
				Reason: oath.ReasonWaiverInvalid,
			})
		}
		var w oath.Waiver
		if err := receiptSvc.DecodeStrictJSON(stmt.Predicate, &w); err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
			logDiag(stderr, *quiet, "decode waiver predicate: %v", err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: st,
				Reason: rc,
			})
		}
		// P1-19: ALWAYS validate structural/semantic waiver invariants AND bind
		// w.SignerID / w.SignerRole to a verified cryptographic signer even when
		// --policy or target flags are omitted.
		if err := receipt.ValidateWaiverStructure(&w, now); err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
			logDiag(stderr, *quiet, "validate waiver structure: %v", err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:    "waive",
				Mode:     oath.ModeObserve,
				Status:   st,
				Reason:   rc,
				WaiverID: w.WaiverID,
			})
		}
		signerMatched := false
		principal := ""
		for _, s := range signers {
			if s.Principal == w.SignerID && strings.EqualFold(s.Role, w.SignerRole) {
				signerMatched = true
				principal = s.Principal
				break
			}
		}
		if !signerMatched {
			logDiag(stderr, *quiet, "waiver signer_id %q (role %q) not matched by verified cryptographic signer", w.SignerID, w.SignerRole)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:    "waive",
				Mode:     oath.ModeObserve,
				Status:   oath.StatusPolicyViolation,
				Reason:   oath.ReasonWaiverInvalid,
				WaiverID: w.WaiverID,
			})
		}
		if pol != nil && (*baseOID != "" || *candOID != "" || *treeOID != "" || *diffDigest != "") {
			if err := receipt.ValidateWaiverCryptoContext(&w, pol, *baseOID, *candOID, *treeOID, *diffDigest, *oldSpec, *newSpec, *newPolicy, signers, now); err != nil {
				st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
				logDiag(stderr, *quiet, "validate waiver scope: %v", err)
				return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
					Scope:    "waive",
					Mode:     oath.ModeObserve,
					Status:   st,
					Reason:   rc,
					WaiverID: w.WaiverID,
				})
			}
		}
		return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
			Scope:    "waive",
			Mode:     oath.ModeObserve,
			Status:   oath.StatusEligible,
			Reason:   oath.ReasonOK,
			WaiverID: w.WaiverID,
			Signer:   principal,
		})
	}

	// --create mode: sign a detached scoped Waiver DSSE envelope.
	if *keySpec == "" || *waiverID == "" || *baseOID == "" || *candOID == "" || *treeOID == "" || *diffDigest == "" {
		logDiag(stderr, *quiet, "--create requires --key, --waiver-id, --base, --candidate, --tree, and --diff")
		return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
			Scope:  "waive",
			Mode:   oath.ModeObserve,
			Status: oath.StatusInconclusive,
			Reason: oath.ReasonWaiverInvalid,
		})
	}
	priv, err := loadEd25519PrivateKey(*keySpec)
	if err != nil {
		logDiag(stderr, *quiet, "load private key: %v", err)
		return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
			Scope:  "waive",
			Mode:   oath.ModeObserve,
			Status: oath.StatusInconclusive,
			Reason: oath.ReasonInvalidSignatureOrSchema,
		})
	}
	expiresAt := now.Add(24 * time.Hour)
	if *expiresStr != "" {
		parsedExp, err := time.Parse(time.RFC3339, *expiresStr)
		if err != nil {
			logDiag(stderr, *quiet, "parse --expires %q: %v", *expiresStr, err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:  "waive",
				Mode:   oath.ModeObserve,
				Status: oath.StatusInconclusive,
				Reason: oath.ReasonInvalidSignatureOrSchema,
			})
		}
		expiresAt = parsedExp.UTC()
	}

	proj := *projectID
	if proj == "" && pol != nil {
		proj = pol.ProjectID
	}
	op := *oldPolicy
	np := *newPolicy
	if op == "" && pol != nil {
		op = pol.Digest
	}
	if np == "" {
		np = op
	}
	ospec := *oldSpec
	nspec := *newSpec
	if ospec == "" {
		ospec = "none"
	}
	if nspec == "" {
		nspec = ospec
	}
	role := strings.TrimSpace(*signerRole)
	if !receipt.AllowedWaiverRoles[strings.ToLower(role)] {
		logDiag(stderr, *quiet, "waiver cannot be signed by role %q", role)
		return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
			Scope:  "waive",
			Mode:   oath.ModeObserve,
			Status: oath.StatusPolicyViolation,
			Reason: oath.ReasonWaiverInvalid,
		})
	}
	qSigners := []string(quorumSigners)
	if len(qSigners) == 0 && *signerID != "" {
		qSigners = []string{*signerID}
	}

	w := oath.Waiver{
		SchemaVersion:       oath.SchemaVersionWaiver,
		WaiverID:            *waiverID,
		ProjectID:           proj,
		TargetRef:           *targetRef,
		BaseCommit:          *baseOID,
		CandidateCommit:     *candOID,
		TreeDigest:          *treeOID,
		DiffDigest:          *diffDigest,
		OldPolicyDigest:     op,
		NewPolicyDigest:     np,
		OldSpecDigest:       ospec,
		NewSpecDigest:       nspec,
		AffectedCases:       []string(affectedCases),
		AffectedControls:    []string(affectedControls),
		PermittedChange:     *permittedChange,
		Reason:              *reasonText,
		SignerID:            *signerID,
		SignerRole:          role,
		PersonalProofRef:    *personalProofRef,
		QuorumSigners:       qSigners,
		ExpiresAt:           &expiresAt,
		OneUse:              *oneUse,
		DistinctFromMeaning: true,
	}
	if pol != nil {
		if err := receiptSvc.ValidateWaiver(&w, pol, *baseOID, *candOID, *treeOID, *diffDigest, now); err != nil {
			st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonWaiverInvalid)
			logDiag(stderr, *quiet, "waiver rejected by policy: %v", err)
			return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
				Scope:    "waive",
				Mode:     oath.ModeObserve,
				Status:   st,
				Reason:   rc,
				WaiverID: w.WaiverID,
			})
		}
	}

	predRaw, err := json.Marshal(w)
	if err != nil {
		logDiag(stderr, *quiet, "marshal waiver: %v", err)
		return int(oath.ExitIncomplete)
	}
	predCanon, err := receiptSvc.CanonicalizeJSON(predRaw)
	if err != nil {
		logDiag(stderr, *quiet, "canonicalize waiver: %v", err)
		return int(oath.ExitIncomplete)
	}
	subjSum := sha256.Sum256(predCanon)
	stmt := &oath.InTotoStatement{
		Type: oath.InTotoStatementTypeV1,
		Subject: []oath.InTotoSubject{
			{
				Name:   w.WaiverID,
				Digest: map[string]string{"sha256": hex.EncodeToString(subjSum[:])},
			},
		},
		PredicateType: oath.PredicateTypeWaiver,
		Predicate:     predCanon,
	}
	env, err := receiptSvc.SignStatement(stmt, oath.SSHSIGNamespaceWaiver, *keyID, priv)
	if err != nil {
		st, rc, _ := gateErrDetails(err, oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema)
		logDiag(stderr, *quiet, "sign waiver envelope: %v", err)
		return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
			Scope:    "waive",
			Mode:     oath.ModeObserve,
			Status:   st,
			Reason:   rc,
			WaiverID: w.WaiverID,
		})
	}
	envRaw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		logDiag(stderr, *quiet, "marshal waiver envelope: %v", err)
		return int(oath.ExitIncomplete)
	}
	if *outPath != "" {
		if err := writeFileAtomic(*outPath, append(envRaw, '\n'), 0o600); err != nil {
			logDiag(stderr, *quiet, "write --out %q: %v", *outPath, err)
			return int(oath.ExitIncomplete)
		}
	} else if !*jsonOut {
		fmt.Fprintln(stdout, string(envRaw))
		return int(oath.ExitSuccess)
	}

	return emitWaiveResult(*jsonOut, *quiet, stdout, stderr, waiveSummary{
		Scope:    "waive",
		Mode:     oath.ModeObserve,
		Status:   oath.StatusEligible,
		Reason:   oath.ReasonOK,
		WaiverID: w.WaiverID,
		Signer:   w.SignerID,
		OutPath:  *outPath,
	})
}

func emitWaiveResult(jsonOut, quiet bool, stdout, stderr io.Writer, sum waiveSummary) int {
	if jsonOut {
		if err := emitJSON(stdout, sum); err != nil {
			logDiag(stderr, quiet, "encode JSON output: %v", err)
			return int(oath.ExitIncomplete)
		}
	} else if !quiet {
		fmt.Fprintf(stdout, "waive: status=%s reason=%s", sum.Status, sum.Reason)
		if sum.WaiverID != "" {
			fmt.Fprintf(stdout, " id=%s", sum.WaiverID)
		}
		fmt.Fprintln(stdout)
	}
	return int(oath.ExitCodeForStatus(sum.Status))
}
