package receipt

import (
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

// Service implements oath.ReceiptService using pure-Go stdlib cryptography and
// strict RFC 8785 / OpenSSH SSHSIG / DSSE / in-toto v1 validation.
type Service struct{}

var _ oath.ReceiptService = (*Service)(nil)

// NewService returns a new stateless ReceiptService.
func NewService() *Service {
	return &Service{}
}

func (s *Service) CanonicalizeJSON(raw []byte) ([]byte, error) {
	return CanonicalizeJSON(raw)
}

func (s *Service) DecodeStrictJSON(raw []byte, dst any) error {
	return DecodeStrictJSON(raw, dst)
}

func (s *Service) SHA256Canonical(v any) (string, error) {
	return SHA256Canonical(v)
}

func (s *Service) SignStatement(stmt *oath.InTotoStatement, namespace string, keyID string, privKey any) (*oath.DSSEEnvelope, error) {
	return SignStatement(stmt, namespace, keyID, privKey)
}

func (s *Service) VerifyEnvelope(env *oath.DSSEEnvelope, namespace string, allowed []oath.SignerIdentity, requiredRoles []string) (*oath.InTotoStatement, *oath.SignerIdentity, error) {
	return VerifyEnvelope(env, namespace, allowed, requiredRoles)
}

func (s *Service) ValidateVerifierOutcome(raw []byte, expectedSalt string, expectedObservableDigest string) (*oath.VerifierOutcome, error) {
	return ValidateVerifierOutcome(raw, expectedSalt, expectedObservableDigest)
}

func (s *Service) ValidateAdmissionReceipt(raw []byte) (*oath.AdmissionReceipt, error) {
	return ValidateAdmissionReceipt(raw)
}

func (s *Service) ValidateWaiver(waiver *oath.Waiver, pol *oath.Policy, baseCommit, candCommit, treeDigest, diffDigest string, now time.Time) error {
	return ValidateWaiver(waiver, pol, baseCommit, candCommit, treeDigest, diffDigest, now)
}

func (s *Service) SanitizePeerFinding(f oath.DiagnosticFinding, hidden bool) oath.DiagnosticFinding {
	return SanitizePeerFinding(f, hidden)
}

func (s *Service) BuildAuditRecord(raw []byte, maxBytes int, reasonCode, retentionPolicy string) (*oath.AuditRecord, []byte) {
	return BuildAuditRecord(raw, maxBytes, reasonCode, retentionPolicy)
}
