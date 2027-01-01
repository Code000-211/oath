package projectrules

import (
	"strings"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

const oldCargoTomlSample = `
[workspace]
resolver = "2"
members = ["crates/core", "crates/app"]

[workspace.package]
version = "0.1.0"
edition = "2021"

[workspace.dependencies]
moebius-core = { version = "0.1.0", path = "crates/core" }
serde = { version = "1.0.210", features = ["derive"] }
`

const newCargoTomlSample = `
[workspace]
resolver = "2"
members = ["crates/core", "crates/app"]

[workspace.package]
version = "0.2.0"
edition = "2021"

[workspace.dependencies]
moebius-core = { version = "0.2.0", path = "crates/core" }
serde = { version = "1.0.210", features = ["derive"] }
`

const oldCargoLockSample = `
version = 4

[[package]]
name = "moebius-core"
version = "0.1.0"
dependencies = [
 "serde",
]

[[package]]
name = "sample-app"
version = "0.1.0"
dependencies = [
 "moebius-core",
]

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"
`

const newCargoLockSample = `
version = 4

[[package]]
name = "moebius-core"
version = "0.2.0"
dependencies = [
 "serde",
]

[[package]]
name = "sample-app"
version = "0.2.0"
dependencies = [
 "moebius-core",
]

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "deadbeef"
`

func bothDiff() []oath.GitDiffEntry {
	return []oath.GitDiffEntry{
		{Status: "M", OldPath: "Cargo.toml", NewPath: "Cargo.toml", OldMode: "100644", NewMode: "100644"},
		{Status: "M", OldPath: "Cargo.lock", NewPath: "Cargo.lock", OldMode: "100644", NewMode: "100644"},
	}
}

func TestEvaluateCargoVersionBump_R25(t *testing.T) {
	// 1. Disabled by default -> stays blocked as standard control change.
	dec, err := EvaluateCargoVersionBump(false, bothDiff(), []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed || dec.Status != oath.StatusReviewRequired || dec.ReasonCode != oath.ReasonControlChangeUnapproved {
		t.Fatalf("disabled rule must stay blocked: dec=%+v err=%v", dec, err)
	}

	// 2. Enabled + complete coordinated bump -> ALLOWED.
	dec, err = EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || !dec.Allowed || dec.Status != oath.StatusEligible || dec.OldVersion != "0.1.0" || dec.NewVersion != "0.2.0" {
		t.Fatalf("valid coordinated bump should pass: dec=%+v err=%v", dec, err)
	}
	if len(dec.UpdatedCrates) != 2 {
		t.Fatalf("expected 2 updated crates, got %v", dec.UpdatedCrates)
	}

	// 3. Split edit (only Cargo.toml) -> REJECTED.
	splitDiff := bothDiff()[:1]
	dec, err = EvaluateCargoVersionBump(true, splitDiff, []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed {
		t.Fatalf("split edit must be rejected: %+v err=%v", dec, err)
	}

	// 4. Mixed control change (build.rs touched) -> REJECTED.
	mixedDiff := append(bothDiff(), oath.GitDiffEntry{Status: "M", OldPath: "build.rs", NewPath: "build.rs"})
	dec, err = EvaluateCargoVersionBump(true, mixedDiff, []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed {
		t.Fatalf("mixed build.rs change must be rejected: %+v err=%v", dec, err)
	}

	// 5. Altered resolver -> REJECTED.
	badResolver := strings.Replace(newCargoTomlSample, `resolver = "2"`, `resolver = "1"`, 1)
	dec, err = EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(badResolver), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed {
		t.Fatalf("altered resolver must be rejected: %+v err=%v", dec, err)
	}

	// 6. Altered third-party checksum -> REJECTED.
	badChecksum := strings.Replace(newCargoLockSample, `checksum = "deadbeef"`, `checksum = "cafebabe"`, 1)
	dec, err = EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(badChecksum))
	if err != nil || dec.Allowed {
		t.Fatalf("altered third-party checksum must be rejected: %+v err=%v", dec, err)
	}

	// 7. Added third-party dependency -> REJECTED.
	addedDep := newCargoTomlSample + "\ntokio = \"1.0\"\n"
	dec, err = EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(addedDep), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed {
		t.Fatalf("added third-party dep must be rejected: %+v err=%v", dec, err)
	}

	// 8. Symlink in diff -> REJECTED.
	symDiff := []oath.GitDiffEntry{
		{Status: "M", OldPath: "Cargo.toml", NewPath: "Cargo.toml", OldMode: "100644", NewMode: "120000", SymlinkTarget: "/etc/passwd"},
		{Status: "M", OldPath: "Cargo.lock", NewPath: "Cargo.lock", OldMode: "100644", NewMode: "100644"},
	}
	dec, err = EvaluateCargoVersionBump(true, symDiff, []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed || dec.Status != oath.StatusPolicyViolation {
		t.Fatalf("symlink must be rejected: %+v err=%v", dec, err)
	}

	// 9. P0-29 Regressions: [[bin]]/[[test]] injection in Cargo.toml and non-package array in Cargo.lock -> REJECTED!
	binInj := newCargoTomlSample + "\n[[bin]]\nname = \"pwn\"\npath = \"evil.rs\"\n"
	dec, err = EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(binInj), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed {
		t.Fatalf("[[bin]] injection must be rejected: %+v err=%v", dec, err)
	}
	testInj := newCargoTomlSample + "\n[[test]]\nname = \"bypass\"\nharness = false\n"
	dec, err = EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(testInj), []byte(oldCargoLockSample), []byte(newCargoLockSample))
	if err != nil || dec.Allowed {
		t.Fatalf("[[test]] injection must be rejected: %+v err=%v", dec, err)
	}
	lockArrInj := newCargoLockSample + "\n[[evil]]\nname = \"x\"\n"
	dec, err = EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(lockArrInj))
	if err != nil || dec.Allowed {
		t.Fatalf("non-package [[evil]] array in Cargo.lock must be rejected: %+v err=%v", dec, err)
	}

	// 10. P0-29 TOML parser hardening: unclosed [, multiline string, dup [table], dotted key, bad semver.
	unclosedArr := strings.Replace(newCargoTomlSample, `members = ["crates/core", "crates/app"]`, `members = ["crates/core"`, 1)
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(unclosedArr), []byte(oldCargoLockSample), []byte(newCargoLockSample)); dec.Allowed {
		t.Fatalf("unclosed TOML array must be rejected: %+v", dec)
	}
	multiStr := newCargoTomlSample + "\ndesc = \"\"\"hello\nworld\"\"\"\n"
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(multiStr), []byte(oldCargoLockSample), []byte(newCargoLockSample)); dec.Allowed {
		t.Fatalf("multiline TOML string must be rejected: %+v", dec)
	}
	dupTable := newCargoTomlSample + "\n[workspace.package]\nversion = \"0.2.0\"\n"
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(dupTable), []byte(oldCargoLockSample), []byte(newCargoLockSample)); dec.Allowed {
		t.Fatalf("duplicate TOML [table] header must be rejected: %+v", dec)
	}
	dottedKey := strings.Replace(newCargoTomlSample, `resolver = "2"`, "a.b = \"c\"", 1)
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(dottedKey), []byte(oldCargoLockSample), []byte(newCargoLockSample)); dec.Allowed {
		t.Fatalf("dotted TOML key must be rejected: %+v", dec)
	}
	badSemver := strings.Replace(newCargoTomlSample, `version = "0.2.0"`, `version = "../evil"`, -1)
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(badSemver), []byte(oldCargoLockSample), []byte(newCargoLockSample)); dec.Allowed {
		t.Fatalf("invalid semver '../evil' must be rejected: %+v", dec)
	}

	// 11. P1-17: Unbumped local crate (sample-app staying at 0.1.0) in Cargo.lock -> REJECTED!
	partialLock := strings.Replace(newCargoLockSample, "name = \"sample-app\"\nversion = \"0.2.0\"", "name = \"sample-app\"\nversion = \"0.1.0\"", 1)
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldCargoTomlSample), []byte(newCargoTomlSample), []byte(oldCargoLockSample), []byte(partialLock)); dec.Allowed {
		t.Fatalf("unbumped local crate in Cargo.lock must be rejected: %+v", dec)
	}
	// 12. P1-17: Root [package] version staying at 0.1.0 when not version.workspace=true -> REJECTED!
	oldWithRootPkg := oldCargoTomlSample + "\n[package]\nname = \"root-pkg\"\nversion = \"0.1.0\"\n"
	newWithStaleRootPkg := newCargoTomlSample + "\n[package]\nname = \"root-pkg\"\nversion = \"0.1.0\"\n"
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldWithRootPkg), []byte(newWithStaleRootPkg), []byte(oldCargoLockSample), []byte(newCargoLockSample)); dec.Allowed {
		t.Fatalf("unbumped root [package] version must be rejected: %+v", dec)
	}
	// Allowed when root [package] uses version.workspace = true!
	oldWithWS := oldCargoTomlSample + "\n[package]\nname = \"root-pkg\"\nversion.workspace = true\n"
	newWithWS := newCargoTomlSample + "\n[package]\nname = \"root-pkg\"\nversion.workspace = true\n"
	if dec, _ := EvaluateCargoVersionBump(true, bothDiff(), []byte(oldWithWS), []byte(newWithWS), []byte(oldCargoLockSample), []byte(newCargoLockSample)); !dec.Allowed {
		t.Fatalf("root [package] with version.workspace = true should be allowed: %+v", dec)
	}
}
