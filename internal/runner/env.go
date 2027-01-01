package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Code000-211/oath/pkg/oath"
)

const defaultImmutablePATH = "/usr/local/go/bin:/usr/bin:/bin"

var blockedEnvExact = map[string]bool{
	"LD_PRELOAD":              true,
	"LD_AUDIT":                true,
	"LD_LIBRARY_PATH":         true,
	"LD_CONFIG":               true,
	"DYLD_INSERT_LIBRARIES":   true,
	"DYLD_LIBRARY_PATH":       true,
	"DYLD_FRAMEWORK_PATH":     true,
	"NODE_OPTIONS":            true,
	"PYTHONSTARTUP":           true,
	"PYTHONPATH":              true,
	"PYTHONOPTIMIZE":          true,
	"PYTEST_ADDOPTS":          true,
	"PYTEST_PLUGINS":          true,
	"JAVA_TOOL_OPTIONS":       true,
	"PERL5OPT":                true,
	"RUBYOPT":                 true,
	"GOFLAGS":                 true,
	"GOEXPERIMENT":            true,
	"GOENV":                   true,
	"GOWORK":                  true,
	"GOCACHE":                 true,
	"GOMODCACHE":              true,
	"GOPATH":                  true,
	"GOROOT":                  true,
	"GOBIN":                   true,
	"GOPROXY":                 true,
	"GONOSUMDB":               true,
	"GOSUMDB":                 true,
	"GOINSECURE":              true,
	"GOOS":                    true,
	"GOARCH":                  true,
	"GOTMPDIR":                true,
	"CC":                      true,
	"CXX":                     true,
	"CGO_ENABLED":             true,
	"CGO_CFLAGS":              true,
	"CGO_LDFLAGS":             true,
	"CGO_CPPFLAGS":            true,
	"CGO_CXXFLAGS":            true,
	"RUSTFLAGS":               true,
	"CARGO_ENCODED_RUSTFLAGS": true,
	"RUSTC_WRAPPER":           true,
	"RUSTC_WORKSPACE_WRAPPER": true,
	"NEXTEST_PROFILE":         true,
	"CTEST_ARGS":              true,
	"GIT_EXEC_PATH":           true,
	"GIT_CONFIG_PARAMETERS":   true,
	"GIT_CONFIG_COUNT":        true,
	"GIT_EXTERNAL_DIFF":       true,
	"GIT_SSH_COMMAND":         true,
	"GIT_TEMPLATE_DIR":        true,
	"GIT_DIR":                 true,
	"GIT_WORK_TREE":           true,
	"BASH_ENV":                true,
	"ENV":                     true,
	"IFS":                     true,
}

var blockedEnvPrefixes = []string{
	"CARGO_TARGET_",
	"GIT_CONFIG_",
}

// IsBlockedEnvVar reports whether key is a dangerous runtime, loader, compiler,
// test-runner, shell, or Git override environment variable (§2).
func IsBlockedEnvVar(key string) bool {
	upper := strings.ToUpper(key)
	if blockedEnvExact[upper] {
		return true
	}
	for _, p := range blockedEnvPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

// BuildMinimalEnv constructs a strict minimal environment starting from an EMPTY map,
// sets an immutable absolute PATH, enforces GOTOOLCHAIN=local by default, and enforces
// a TRUE allowlist on overrides: every key in overrides must also be explicitly present
// in allowed with an identical value, and case-insensitive key collisions are rejected
// in both maps (P0-11, §2).
// It returns sorted "K=V" entries and a deterministic SHA-256 envDigest.
func BuildMinimalEnv(allowed map[string]string, overrides map[string]string) ([]string, string, error) {
	envMap := make(map[string]string, len(allowed)+2)
	allowedUpper := make(map[string]string, len(allowed))

	// Populate explicitly audited & allowlisted variables first, rejecting case-insensitive collisions.
	for k, v := range allowed {
		if err := validateEnvPair(k, v); err != nil {
			return nil, "", err
		}
		upper := strings.ToUpper(k)
		if prev, exists := allowedUpper[upper]; exists {
			return nil, "", oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("case-insensitive environment key collision in allowed: %q and %q", prev, k),
				false,
				nil,
			)
		}
		if upper == "PATH" {
			if err := validateAbsolutePATH(v); err != nil {
				return nil, "", err
			}
		}
		allowedUpper[upper] = k
		envMap[k] = v
	}

	// Ensure immutable absolute PATH (checked case-insensitively).
	if _, ok := allowedUpper["PATH"]; !ok {
		envMap["PATH"] = defaultImmutablePATH
	}

	// Enforce GOTOOLCHAIN=local by default (checked case-insensitively).
	if _, ok := allowedUpper["GOTOOLCHAIN"]; !ok {
		envMap["GOTOOLCHAIN"] = "local"
	}

	// Apply overrides under a TRUE allowlist: reject any key not present in allowed,
	// reject case-insensitive collisions, and never permit changing PATH, GOTOOLCHAIN,
	// or any allowlisted value (P0-11).
	overridesUpper := make(map[string]string, len(overrides))
	for k, v := range overrides {
		if err := validateEnvPair(k, v); err != nil {
			return nil, "", err
		}
		upper := strings.ToUpper(k)
		if prev, exists := overridesUpper[upper]; exists {
			return nil, "", oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("case-insensitive environment key collision in overrides: %q and %q", prev, k),
				false,
				nil,
			)
		}
		overridesUpper[upper] = k

		allowedKey, inAllowed := allowedUpper[upper]
		if !inAllowed {
			if upper == "PATH" {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					"cannot override default immutable PATH; PATH is not explicitly allowlisted",
					false,
					nil,
				)
			}
			if upper == "GOTOOLCHAIN" {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("GOTOOLCHAIN override to %q blocked; must be \"local\" unless explicitly audited", v),
					false,
					nil,
				)
			}
			if IsBlockedEnvVar(k) {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("blocked dangerous environment override %q", k),
					false,
					nil,
				)
			}
			return nil, "", oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("environment override %q rejected: key is not in allowlist", k),
				false,
				nil,
			)
		}

		if k != allowedKey {
			return nil, "", oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("case-insensitive environment key collision between override %q and allowed %q", k, allowedKey),
				false,
				nil,
			)
		}
		if upper == "PATH" {
			if err := validateAbsolutePATH(v); err != nil {
				return nil, "", err
			}
			if envMap[allowedKey] != v {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					"cannot override audited PATH",
					false,
					nil,
				)
			}
			continue
		}
		if upper == "GOTOOLCHAIN" {
			if envMap[allowedKey] != v {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					"cannot override audited GOTOOLCHAIN",
					false,
					nil,
				)
			}
			continue
		}
		if envMap[allowedKey] != v {
			return nil, "", oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonPolicyViolation,
				fmt.Sprintf("override for allowlisted environment variable %q does not match allowlisted value", k),
				false,
				nil,
			)
		}
	}

	entries, digest := finalizeEnvEntries(envMap)
	return entries, digest, nil
}

func finalizeEnvEntries(envMap map[string]string) ([]string, string) {
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]string, 0, len(keys))
	h := sha256.New()
	for _, k := range keys {
		entry := k + "=" + envMap[k]
		entries = append(entries, entry)
		h.Write([]byte(entry))
		h.Write([]byte{0})
	}
	return entries, hex.EncodeToString(h.Sum(nil))
}

func validateEnvPair(k, v string) error {
	if k == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "empty environment variable key", false, nil)
	}
	if strings.ContainsRune(k, '=') || strings.ContainsRune(k, 0) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("invalid environment variable key %q", k), false, nil)
	}
	if strings.ContainsRune(v, 0) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("NUL byte in value for environment variable %q", k), false, nil)
	}
	return nil
}

func validateAbsolutePATH(pathVal string) error {
	if pathVal == "" {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, "PATH must not be empty", false, nil)
	}
	parts := strings.Split(pathVal, string(os.PathListSeparator))
	for _, p := range parts {
		if p == "" || !filepath.IsAbs(p) {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("PATH entry %q must be non-empty and absolute", p), false, nil)
		}
		if p == "." || p == ".." {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonPolicyViolation, fmt.Sprintf("relative PATH entry %q forbidden", p), false, nil)
		}
	}
	return nil
}
