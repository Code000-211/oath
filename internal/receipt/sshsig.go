package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/Code000-211/oath/pkg/oath"
)

const (
	sshsigMagic     = "SSHSIG"
	sshsigVersion   = uint32(1)
	sshKeyTypeEd255 = "ssh-ed25519"
	sshsigPEMType   = "SSH SIGNATURE"
)

// GenerateEd25519Keypair generates a fresh Ed25519 keypair and its OpenSSH
// authorized_keys / allowed_signers public key line.
func GenerateEd25519Keypair() (ed25519.PublicKey, ed25519.PrivateKey, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	wire := encodeSSHPublicKeyBlob(pub)
	line := sshKeyTypeEd255 + " " + base64.StdEncoding.EncodeToString(wire)
	return pub, priv, line, nil
}

// FormatOpenSSHPublicKey formats an Ed25519 public key into a canonical
// OpenSSH ssh-ed25519 public key line suitable for allowed_signers verification.
func FormatOpenSSHPublicKey(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("invalid ed25519 public key size %d", len(pub))
	}
	wire := encodeSSHPublicKeyBlob(pub)
	return sshKeyTypeEd255 + " " + base64.StdEncoding.EncodeToString(wire), nil
}

// ParseOpenSSHPublicKey parses an OpenSSH ssh-ed25519 public key line and
// returns the Ed25519 public key and its lowercase hex SHA-256 key ID over the
// SSH wire public key blob.
func ParseOpenSSHPublicKey(line string) (ed25519.PublicKey, string, error) {
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 2 {
		return nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "malformed OpenSSH public key line", false, nil)
	}
	if fields[0] != sshKeyTypeEd255 {
		return nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported OpenSSH key type %q (only %s allowed)", fields[0], sshKeyTypeEd255), false, nil)
	}
	blob, err := base64.StdEncoding.Strict().DecodeString(fields[1])
	if err != nil {
		return nil, "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid base64 in OpenSSH public key", false, err)
	}
	pub, err := parseSSHPublicKeyBlob(blob)
	if err != nil {
		return nil, "", err
	}
	return pub, sshPublicKeyID(blob), nil
}

// SignSSHSIG signs msg with priv under namespace using OpenSSH PROTOCOL.sshsig
// wire format (version 1, ssh-ed25519, sha512) and returns PEM-armored bytes.
func SignSSHSIG(priv ed25519.PrivateKey, namespace string, msg []byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid ed25519 private key length", false, nil)
	}
	if namespace == "" {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "SSHSIG namespace must not be empty", false, nil)
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubBlob := encodeSSHPublicKeyBlob(pub)

	hashSum := sha512.Sum512(msg)
	toSign := buildSSHSIGPayload(namespace, "", "sha512", hashSum[:])
	rawSig := ed25519.Sign(priv, toSign)

	var sigBlob bytes.Buffer
	writeSSHString(&sigBlob, []byte(sshKeyTypeEd255))
	writeSSHString(&sigBlob, rawSig)

	var outer bytes.Buffer
	outer.WriteString(sshsigMagic)
	writeSSHUint32(&outer, sshsigVersion)
	writeSSHString(&outer, pubBlob)
	writeSSHString(&outer, []byte(namespace))
	writeSSHString(&outer, nil) // reserved (empty)
	writeSSHString(&outer, []byte("sha512"))
	writeSSHString(&outer, sigBlob.Bytes())

	return pem.EncodeToMemory(&pem.Block{
		Type:  sshsigPEMType,
		Bytes: outer.Bytes(),
	}), nil
}

// VerifySSHSIG verifies a PEM-armored OpenSSH PROTOCOL.sshsig Ed25519 signature
// against pub, namespace, and msg.
func VerifySSHSIG(sigPEM []byte, pub ed25519.PublicKey, namespace string, msg []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid ed25519 public key length", false, nil)
	}
	if namespace == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "SSHSIG namespace must not be empty", false, nil)
	}
	block, rest := pem.Decode(sigPEM)
	if block == nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid SSHSIG PEM encoding", false, nil)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing data after SSHSIG PEM block", false, nil)
	}
	if block.Type != sshsigPEMType {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unexpected PEM block type %q", block.Type), false, nil)
	}
	if len(block.Headers) != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unexpected PEM headers in SSHSIG block", false, nil)
	}

	r := &sshReader{data: block.Bytes}
	magic, err := r.readRaw(len(sshsigMagic))
	if err != nil || string(magic) != sshsigMagic {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid SSHSIG magic preamble", false, err)
	}
	ver, err := r.readUint32()
	if err != nil || ver != sshsigVersion {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported SSHSIG version %d", ver), false, err)
	}
	pubBlob, err := r.readString()
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "truncated SSHSIG public key blob", false, err)
	}
	sigPub, err := parseSSHPublicKeyBlob(pubBlob)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(sigPub, pub) != 1 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "SSHSIG embedded public key does not match expected signer", false, nil)
	}
	sigNS, err := r.readString()
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "truncated SSHSIG namespace", false, err)
	}
	if string(sigNS) != namespace {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("SSHSIG namespace mismatch: got %q, want %q", string(sigNS), namespace), false, nil)
	}
	reserved, err := r.readString()
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "truncated SSHSIG reserved field", false, err)
	}
	if len(reserved) != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unexpected non-empty SSHSIG reserved field", false, nil)
	}
	hashAlgBytes, err := r.readString()
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "truncated SSHSIG hash algorithm", false, err)
	}
	hashAlg := string(hashAlgBytes)
	var digest []byte
	switch hashAlg {
	case "sha512":
		sum := sha512.Sum512(msg)
		digest = sum[:]
	case "sha256":
		sum := sha256.Sum256(msg)
		digest = sum[:]
	default:
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported SSHSIG hash algorithm %q", hashAlg), false, nil)
	}
	sigBlob, err := r.readString()
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "truncated SSHSIG signature blob", false, err)
	}
	if r.remaining() != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing bytes in SSHSIG blob", false, nil)
	}

	sr := &sshReader{data: sigBlob}
	sigType, err := sr.readString()
	if err != nil || string(sigType) != sshKeyTypeEd255 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported SSHSIG signature algorithm %q", string(sigType)), false, err)
	}
	rawSig, err := sr.readString()
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid ed25519 signature size in SSHSIG", false, err)
	}
	if sr.remaining() != 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing bytes in SSHSIG signature blob", false, nil)
	}

	toVerify := buildSSHSIGPayload(namespace, string(reserved), hashAlg, digest)
	if !ed25519.Verify(pub, toVerify, rawSig) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "SSHSIG ed25519 signature verification failed", false, nil)
	}
	return nil
}

// ParseAllowedSigners parses an OpenSSH allowed_signers file into typed
// oath.SignerIdentity entries. It recognizes role metadata in principals or
// options (e.g. "alice@example.com,role=maintainer" or `role="verifier"`) and
// optional "revoked" markers.
func ParseAllowedSigners(raw []byte) ([]oath.SignerIdentity, error) {
	lines := strings.Split(string(raw), "\n")
	var signers []oath.SignerIdentity
	for lineNo, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		tokens, err := splitAllowedSignersLine(trimmed)
		if err != nil {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: %v", lineNo+1, err), false, err)
		}
		if len(tokens) < 3 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: expected at least principal, keytype, pubkey", lineNo+1), false, nil)
		}

		principalsField := tokens[0]
		var optionsField string
		var keyIdx int
		if isSSHKeyType(tokens[1]) {
			keyIdx = 1
		} else {
			if len(tokens) < 4 {
				return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: expected keytype and pubkey after options", lineNo+1), false, nil)
			}
			optionsField = tokens[1]
			keyIdx = 2
		}

		pubLine := tokens[keyIdx] + " " + tokens[keyIdx+1]
		pub, keyID, err := ParseOpenSSHPublicKey(pubLine)
		if err != nil {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: invalid public key", lineNo+1), false, err)
		}
		canonicalPubLine := sshKeyTypeEd255 + " " + base64.StdEncoding.EncodeToString(encodeSSHPublicKeyBlob(pub))

		var principalParts []string
		var role string
		var revoked bool
		var namespaces []string
		var validAfter *time.Time
		var validBefore *time.Time

		for _, item := range splitCommaRespectingQuotes(principalsField) {
			part := strings.TrimSpace(item)
			if part == "" {
				continue
			}
			switch {
			case strings.HasPrefix(part, "role="):
				role = strings.Trim(strings.TrimPrefix(part, "role="), `"`)
			case strings.EqualFold(part, "revoked") || strings.EqualFold(part, "revoked=true"):
				revoked = true
			default:
				principalParts = append(principalParts, part)
			}
		}
		if optionsField != "" {
			for _, item := range splitCommaRespectingQuotes(optionsField) {
				part := strings.TrimSpace(item)
				if part == "" {
					continue
				}
				switch {
				case strings.HasPrefix(part, "role="):
					role = strings.Trim(strings.TrimPrefix(part, "role="), `"`)
				case strings.EqualFold(part, "revoked") || strings.EqualFold(part, "revoked=true"):
					revoked = true
				case strings.HasPrefix(part, "namespaces="):
					val := strings.Trim(strings.TrimPrefix(part, "namespaces="), `"`)
					for _, ns := range strings.Split(val, ",") {
						ns = strings.TrimSpace(ns)
						if ns == "" || ns == "*" {
							return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: invalid namespace entry %q", lineNo+1, ns), false, nil)
						}
						namespaces = append(namespaces, ns)
					}
					if len(namespaces) == 0 {
						return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: empty namespaces option", lineNo+1), false, nil)
					}
				case strings.HasPrefix(part, "valid-after="):
					val := strings.Trim(strings.TrimPrefix(part, "valid-after="), `"`)
					ts, err := parseAllowedSignersTime(val)
					if err != nil {
						return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: invalid valid-after %q", lineNo+1, val), false, err)
					}
					validAfter = &ts
				case strings.HasPrefix(part, "valid-before="):
					val := strings.Trim(strings.TrimPrefix(part, "valid-before="), `"`)
					ts, err := parseAllowedSignersTime(val)
					if err != nil {
						return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: invalid valid-before %q", lineNo+1, val), false, err)
					}
					validBefore = &ts
				default:
					return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: unsupported option %q", lineNo+1, part), false, nil)
				}
			}
		}
		if len(principalParts) == 0 {
			return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("allowed_signers line %d: missing principal", lineNo+1), false, nil)
		}

		signers = append(signers, oath.SignerIdentity{
			Principal:   strings.Join(principalParts, ","),
			Role:        role,
			PublicKey:   canonicalPubLine,
			KeyID:       keyID,
			Revoked:     revoked,
			Namespaces:  namespaces,
			ValidAfter:  validAfter,
			ValidBefore: validBefore,
		})
	}
	return signers, nil
}

func parseAllowedSignersTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	layouts := []string{
		time.RFC3339,
		"20060102150405Z",
		"200601021504Z",
		"20060102Z",
		"20060102150405",
		"200601021504",
		"20060102",
	}
	for _, layout := range layouts {
		if ts, err := time.ParseInLocation(layout, raw, time.UTC); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unrecognized timestamp %q", raw)
}

func isSSHKeyType(tok string) bool {
	return tok == sshKeyTypeEd255 ||
		strings.HasPrefix(tok, "ssh-") ||
		strings.HasPrefix(tok, "ecdsa-") ||
		strings.HasPrefix(tok, "sk-")
}

func splitAllowedSignersLine(line string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inQuotes := false
	inToken := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(c)
			inToken = true
			continue
		}
		if !inQuotes && (c == ' ' || c == '\t' || c == '\r') {
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(c)
		inToken = true
	}
	if inQuotes {
		return nil, fmt.Errorf("unterminated quote")
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, nil
}

func splitCommaRespectingQuotes(s string) []string {
	var out []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(c)
			continue
		}
		if c == ',' && !inQuotes {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	out = append(out, cur.String())
	return out
}

func encodeSSHPublicKeyBlob(pub ed25519.PublicKey) []byte {
	var b bytes.Buffer
	writeSSHString(&b, []byte(sshKeyTypeEd255))
	writeSSHString(&b, pub)
	return b.Bytes()
}

func parseSSHPublicKeyBlob(blob []byte) (ed25519.PublicKey, error) {
	r := &sshReader{data: blob}
	ktype, err := r.readString()
	if err != nil || string(ktype) != sshKeyTypeEd255 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unsupported SSH public key type %q", string(ktype)), false, err)
	}
	keyBytes, err := r.readString()
	if err != nil || len(keyBytes) != ed25519.PublicKeySize {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid ed25519 public key length", false, err)
	}
	if r.remaining() != 0 {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing bytes in SSH public key blob", false, nil)
	}
	pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pub, keyBytes)
	return pub, nil
}

func sshPublicKeyID(pubBlob []byte) string {
	sum := sha256.Sum256(pubBlob)
	return hex.EncodeToString(sum[:])
}

func buildSSHSIGPayload(namespace, reserved, hashAlg string, digest []byte) []byte {
	var b bytes.Buffer
	b.WriteString(sshsigMagic)
	writeSSHString(&b, []byte(namespace))
	writeSSHString(&b, []byte(reserved))
	writeSSHString(&b, []byte(hashAlg))
	writeSSHString(&b, digest)
	return b.Bytes()
}

func writeSSHUint32(b *bytes.Buffer, v uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	b.Write(buf[:])
}

func writeSSHString(b *bytes.Buffer, data []byte) {
	writeSSHUint32(b, uint32(len(data)))
	b.Write(data)
}

type sshReader struct {
	data []byte
	pos  int
}

func (r *sshReader) remaining() int {
	return len(r.data) - r.pos
}

func (r *sshReader) readRaw(n int) ([]byte, error) {
	if n < 0 || r.remaining() < n {
		return nil, fmt.Errorf("unexpected EOF reading %d bytes", n)
	}
	out := r.data[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *sshReader) readUint32() (uint32, error) {
	b, err := r.readRaw(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *sshReader) readString() ([]byte, error) {
	n, err := r.readUint32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(r.remaining()) {
		return nil, fmt.Errorf("string length %d exceeds remaining %d bytes", n, r.remaining())
	}
	return r.readRaw(int(n))
}
