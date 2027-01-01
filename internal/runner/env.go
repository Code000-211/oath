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
	"LD_PRELOAD":               true,
	"LD_AUDIT":                 true,
	"LD_LIBRARY_PATH":          true,
	"DYLD_INSERT_LIBRARIES":    true,
	"NODE_OPTIONS":             true,
	"PYTHONSTARTUP":            true,
	"PYTHONPATH":               true,
	"PYTHONOPTIMIZE":           true,
	"PYTEST_ADDOPTS":           true,
	"PYTEST_PLUGINS":           true,
	"GOFLAGS":                  true,
	"GOEXPERIMENT":             true,
	"CC":                       true,
	"CXX":                      true,
	"CGO_CFLAGS":               true,
	"RUSTFLAGS":                true,
	"CARGO_ENCODED_RUSTFLAGS":  true,
	"RUSTC_WRAPPER":            true,
	"RUSTC_WORKSPACE_WRAPPER":  true,
	"NEXTEST_PROFILE":          true,
	"CTEST_ARGS":               true,
	"GIT_CONFIG_COUNT":         true,
}

var blockedEnvPrefixes = []string{
	"CARGO_TARGET_",
	"GIT_CONFIG_KEY_",
	"GIT_CONFIG_VALUE_",
}

// IsBlockedEnvVar reports whether key is a dangerous runtime, loader, compiler,
// test-runner, or Git override environment variable (§2).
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
// sets an immutable absolute PATH, enforces GOTOOLCHAIN=local by default, and rejects
// dangerous overrides unless explicitly audited & allowlisted in allowed.
// It returns sorted "K=V" entries and a deterministic SHA-256 envDigest.
func BuildMinimalEnv(allowed map[string]string, overrides map[string]string) ([]string, string, error) {
	envMap := make(map[string]string, len(allowed)+2)

	// Populate explicitly audited & allowlisted variables first.
	for k, v := range allowed {
		if err := validateEnvPair(k, v); err != nil {
			return nil, "", err
		}
		if k == "PATH" {
			if err := validateAbsolutePATH(v); err != nil {
				return nil, "", err
			}
		}
		envMap[k] = v
	}

	// Ensure immutable absolute PATH.
	if _, ok := envMap["PATH"]; !ok {
		envMap["PATH"] = defaultImmutablePATH
	}

	// Enforce GOTOOLCHAIN=local by default.
	if _, ok := envMap["GOTOOLCHAIN"]; !ok {
		envMap["GOTOOLCHAIN"] = "local"
	}

	// Apply overrides strictly: reject dangerous overrides unless identically audited in allowed.
	for k, v := range overrides {
		if err := validateEnvPair(k, v); err != nil {
			return nil, "", err
		}
		if k == "PATH" {
			if err := validateAbsolutePATH(v); err != nil {
				return nil, "", err
			}
			if auditedVal, ok := allowed[k]; ok && auditedVal != v {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("cannot override audited PATH"),
					false,
					nil,
				)
			}
			envMap[k] = v
			continue
		}
		if k == "GOTOOLCHAIN" {
			auditedVal, audited := allowed[k]
			if audited && auditedVal != v {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("cannot override audited GOTOOLCHAIN"),
					false,
					nil,
				)
			}
			if !audited && v != "local" {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("GOTOOLCHAIN override to %q blocked; must be \"local\" unless explicitly audited", v),
					false,
					nil,
				)
			}
			envMap[k] = v
			continue
		}
		if IsBlockedEnvVar(k) {
			auditedVal, audited := allowed[k]
			if !audited {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("blocked dangerous environment override %q", k),
					false,
					nil,
				)
			}
			if auditedVal != v {
				return nil, "", oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonPolicyViolation,
					fmt.Sprintf("override for audited environment variable %q does not match allowlisted value", k),
					false,
					nil,
				)
			}
		}
		envMap[k] = v
	}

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
	digest := hex.EncodeToString(h.Sum(nil))
	return entries, digest, nil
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
