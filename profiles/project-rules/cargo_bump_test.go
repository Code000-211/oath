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
name = "moebius-app"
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
name = "moebius-app"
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
}
