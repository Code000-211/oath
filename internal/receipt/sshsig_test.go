package receipt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func TestSSHSIGRoundtripAndNegativeCases(t *testing.T) {
	pub, priv, pubLine, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	parsedPub, keyID, err := ParseOpenSSHPublicKey(pubLine)
	if err != nil {
		t.Fatalf("ParseOpenSSHPublicKey: %v", err)
	}
	if !pub.Equal(parsedPub) {
		t.Fatal("parsed public key mismatch")
	}
	if len(keyID) != 64 {
		t.Fatalf("expected 64-hex keyID, got %q", keyID)
	}

	msg := []byte("DSSEv1 27 application/vnd.in-toto+json 2 {}")
	sigPEM, err := SignSSHSIG(priv, oath.SSHSIGNamespaceVerifier, msg)
	if err != nil {
		t.Fatalf("SignSSHSIG: %v", err)
	}
	if err := VerifySSHSIG(sigPEM, pub, oath.SSHSIGNamespaceVerifier, msg); err != nil {
		t.Fatalf("VerifySSHSIG valid: %v", err)
	}

	// Wrong namespace must fail.
	if err := VerifySSHSIG(sigPEM, pub, oath.SSHSIGNamespaceAdmission, msg); err == nil {
		t.Fatal("expected error for wrong namespace")
	}
	// Tampered message must fail.
	if err := VerifySSHSIG(sigPEM, pub, oath.SSHSIGNamespaceVerifier, append(msg, '!')); err == nil {
		t.Fatal("expected error for tampered message")
	}
	// Wrong public key must fail.
	otherPub, _, _, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair other: %v", err)
	}
	if err := VerifySSHSIG(sigPEM, otherPub, oath.SSHSIGNamespaceVerifier, msg); err == nil {
		t.Fatal("expected error for wrong public key")
	}
	// Trailing PEM garbage must fail.
	if err := VerifySSHSIG(append(sigPEM, []byte("junk")...), pub, oath.SSHSIGNamespaceVerifier, msg); err == nil {
		t.Fatal("expected error for trailing PEM garbage")
	}
	// Wrong PEM header type must fail.
	blk, _ := pem.Decode(sigPEM)
	badPEM := pem.EncodeToMemory(&pem.Block{Type: "WRONG TYPE", Bytes: blk.Bytes})
	if err := VerifySSHSIG(badPEM, pub, oath.SSHSIGNamespaceVerifier, msg); err == nil {
		t.Fatal("expected error for wrong PEM type")
	}
	// Empty namespace must fail.
	if _, err := SignSSHSIG(priv, "", msg); err == nil {
		t.Fatal("expected error for empty namespace")
	}
	if _, err := SignSSHSIG(ed25519.PrivateKey{1, 2, 3}, oath.SSHSIGNamespaceVerifier, msg); err == nil {
		t.Fatal("expected error for short private key")
	}
}

func TestParseAllowedSigners(t *testing.T) {
	_, _, pub1, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, _, pub2, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	_, _, pub3, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}

	raw := strings.Join([]string{
		"# comment line",
		"",
		"alice@example.com,role=maintainer " + pub1 + " alice",
		`verifier@ci namespaces="oath-verifier-v1,oath-admission-v1",role="verifier" ` + pub2,
		"old@example.com,role=maintainer revoked " + pub3 + " compromised",
	}, "\n")

	signers, err := ParseAllowedSigners([]byte(raw))
	if err != nil {
		t.Fatalf("ParseAllowedSigners: %v", err)
	}
	if len(signers) != 3 {
		t.Fatalf("got %d signers, want 3", len(signers))
	}
	if signers[0].Principal != "alice@example.com" || signers[0].Role != "maintainer" || signers[0].Revoked {
		t.Fatalf("unexpected signer[0]: %+v", signers[0])
	}
	if signers[1].Principal != "verifier@ci" || signers[1].Role != "verifier" || signers[1].Revoked {
		t.Fatalf("unexpected signer[1]: %+v", signers[1])
	}
	if signers[2].Principal != "old@example.com" || signers[2].Role != "maintainer" || !signers[2].Revoked {
		t.Fatalf("unexpected signer[2]: %+v", signers[2])
	}

	// Unsupported key type must fail.
	badRSA := "bob@example.com ssh-rsa " + base64.StdEncoding.EncodeToString([]byte("not-ed25519"))
	if _, err := ParseAllowedSigners([]byte(badRSA)); err == nil {
		t.Fatal("expected error for non-ed25519 key")
	}
	// Missing fields must fail.
	if _, err := ParseAllowedSigners([]byte("onlyonefield")); err == nil {
		t.Fatal("expected error for malformed allowed_signers line")
	}
}

func TestSSHSIGInteroperabilityWithOpenSSHKeygen(t *testing.T) {
	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed; skipping real OpenSSH interop test")
	}

	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "id_ed25519")
	cmd := exec.Command(sshKeygen, "-q", "-t", "ed25519", "-N", "", "-f", keyPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen generate failed: %v\n%s", err, out)
	}

	pubBytes, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ParseOpenSSHPublicKey(string(pubBytes))
	if err != nil {
		t.Fatalf("ParseOpenSSHPublicKey(ssh-keygen pub): %v", err)
	}

	allowedPath := filepath.Join(tmp, "allowed_signers")
	allowedLine := "tester@oath.dev " + strings.TrimSpace(string(pubBytes)) + "\n"
	if err := os.WriteFile(allowedPath, []byte(allowedLine), 0o600); err != nil {
		t.Fatal(err)
	}

	msg := []byte("DSSEv1 27 application/vnd.in-toto+json 42 {\"_type\":\"https://in-toto.io/Statement/v1\"}")
	msgPath := filepath.Join(tmp, "payload.bin")
	if err := os.WriteFile(msgPath, msg, 0o600); err != nil {
		t.Fatal(err)
	}

	// Direction 1: real ssh-keygen -Y sign -> pure-Go VerifySSHSIG.
	signCmd := exec.Command(sshKeygen, "-Y", "sign", "-f", keyPath, "-n", oath.SSHSIGNamespaceVerifier, msgPath)
	if out, err := signCmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y sign failed: %v\n%s", err, out)
	}
	realSig, err := os.ReadFile(msgPath + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySSHSIG(realSig, pub, oath.SSHSIGNamespaceVerifier, msg); err != nil {
		t.Fatalf("VerifySSHSIG rejected real ssh-keygen signature: %v", err)
	}
	if err := VerifySSHSIG(realSig, pub, oath.SSHSIGNamespaceAdmission, msg); err == nil {
		t.Fatal("VerifySSHSIG accepted real ssh-keygen signature under wrong namespace")
	}

	// Direction 2: pure-Go SignSSHSIG -> real ssh-keygen -Y verify.
	goPub, goPriv, goPubLine, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	goSig, err := SignSSHSIG(goPriv, oath.SSHSIGNamespaceAdmission, msg)
	if err != nil {
		t.Fatalf("SignSSHSIG: %v", err)
	}
	goSigPath := filepath.Join(tmp, "go.sig")
	if err := os.WriteFile(goSigPath, goSig, 0o600); err != nil {
		t.Fatal(err)
	}
	goAllowedPath := filepath.Join(tmp, "go_allowed_signers")
	if err := os.WriteFile(goAllowedPath, []byte("go-signer@oath.dev "+goPubLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	verifyCmd := exec.Command(sshKeygen, "-Y", "verify",
		"-f", goAllowedPath,
		"-I", "go-signer@oath.dev",
		"-n", oath.SSHSIGNamespaceAdmission,
		"-s", goSigPath,
	)
	verifyCmd.Stdin = strings.NewReader(string(msg))
	if out, err := verifyCmd.CombinedOutput(); err != nil {
		t.Fatalf("real ssh-keygen -Y verify rejected Go SSHSIG: %v\n%s", err, out)
	}

	// Negative check with real ssh-keygen -Y verify on wrong namespace.
	badVerify := exec.Command(sshKeygen, "-Y", "verify",
		"-f", goAllowedPath,
		"-I", "go-signer@oath.dev",
		"-n", oath.SSHSIGNamespaceVerifier,
		"-s", goSigPath,
	)
	badVerify.Stdin = strings.NewReader(string(msg))
	if err := badVerify.Run(); err == nil {
		t.Fatal("expected ssh-keygen -Y verify to reject wrong namespace")
	}

	// Verify pure-Go self-check on the same key.
	if err := VerifySSHSIG(goSig, goPub, oath.SSHSIGNamespaceAdmission, msg); err != nil {
		t.Fatalf("VerifySSHSIG(goSig): %v", err)
	}
}
