package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Code000-211/oath/pkg/oath"
)

// ValidateCacheConfig enforces physical cache separation per (tier, trustDomain),
// rejects local user cache paths in CI, enforces cold/empty or immutable base caches
// in Tier 3, and ensures --no-cache never reuses an existing populated build cache (R62).
func ValidateCacheConfig(tier oath.IsolationTier, trustDomain string, buildCacheDir string, ciMode bool, noCache bool) error {
	if buildCacheDir == "" {
		// No persistent cache dir requested (ephemeral/cold per run).
		return nil
	}

	if !filepath.IsAbs(buildCacheDir) {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("build cache directory %q must be an absolute path", buildCacheDir),
			false,
			nil,
		)
	}

	cleanDir := filepath.Clean(buildCacheDir)
	if trustDomain == "" {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonCacheIsolationViolation,
			"trust domain must be specified when using a persistent build cache directory",
			false,
			nil,
		)
	}
	if strings.ContainsAny(trustDomain, `/\`) || strings.Contains(trustDomain, "..") {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("invalid trust domain identifier %q", trustDomain),
			false,
			nil,
		)
	}

	// Reject local user cache paths in CI (check both raw cleaned path and resolved symlink target).
	if ciMode {
		if isLocalUserCachePath(cleanDir) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("local user cache path %q is forbidden in CI mode", cleanDir),
				false,
				nil,
			)
		}
		if resolved, err := filepath.EvalSymlinks(cleanDir); err == nil {
			if isLocalUserCachePath(filepath.Clean(resolved)) {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("cache symlink target %q resolves to forbidden local user cache path in CI mode", resolved),
					false,
					nil,
				)
			}
		}
	}

	// Enforce physical path partitioning by isolation tier and trust domain.
	segments := splitPathSegments(cleanDir)
	wantTierA := fmt.Sprintf("tier%d", tier)
	wantTierB := fmt.Sprintf("tier-%d", tier)
	hasOwnTier := false
	for _, seg := range segments {
		lower := strings.ToLower(seg)
		if lower == wantTierA || lower == wantTierB {
			hasOwnTier = true
			continue
		}
		// Reject any directory belonging to a DIFFERENT isolation tier.
		for t := oath.Tier0; t <= oath.Tier3; t++ {
			if t == tier {
				continue
			}
			if lower == fmt.Sprintf("tier%d", t) || lower == fmt.Sprintf("tier-%d", t) {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("cache directory %q crosses isolation tier boundary (expected tier %d, found %q)", cleanDir, tier, seg),
					false,
					nil,
				)
			}
		}
	}
	if !hasOwnTier {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("cache directory %q is not physically partitioned for isolation tier %d (expected segment %q or %q)", cleanDir, tier, wantTierA, wantTierB),
			false,
			nil,
		)
	}

	hasDomain := false
	for _, seg := range segments {
		if seg == trustDomain {
			hasDomain = true
			break
		}
	}
	if !hasDomain {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("cache directory %q is not physically partitioned for trust domain %q", cleanDir, trustDomain),
			false,
			nil,
		)
	}

	// Tier 3 requires cold/empty cache or an immutable (read-only) base layer.
	// When noCache is true, any existing cache directory must also be empty/cold.
	if tier == oath.Tier3 || noCache {
		info, err := os.Stat(cleanDir)
		if err == nil {
			if !info.IsDir() {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("cache path %q is not a directory", cleanDir),
					false,
					nil,
				)
			}
			entries, readErr := os.ReadDir(cleanDir)
			if readErr != nil {
				return oath.NewGateError(
					oath.StatusInconclusive,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("cannot inspect cache directory %q: %v", cleanDir, readErr),
					false,
					readErr,
				)
			}
			if len(entries) > 0 {
				isImmutable := info.Mode().Perm()&0o222 == 0
				if noCache {
					return oath.NewGateError(
						oath.StatusPolicyViolation,
						oath.ReasonCacheIsolationViolation,
						fmt.Sprintf("--no-cache requires a cold/empty cache directory, but %q is non-empty", cleanDir),
						false,
						nil,
					)
				}
				if tier == oath.Tier3 && !isImmutable {
					return oath.NewGateError(
						oath.StatusPolicyViolation,
						oath.ReasonCacheIsolationViolation,
						fmt.Sprintf("Tier 3 requires cold/empty cache or immutable read-only base, but %q is writable and non-empty", cleanDir),
						false,
						nil,
					)
				}
			}
		} else if !os.IsNotExist(err) {
			return oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cannot stat cache directory %q: %v", cleanDir, err),
				false,
				err,
			)
		}
	}

	return nil
}

// ShouldForceCountOne reports whether `-count=1` must be injected into a Go test command (R62).
func ShouldForceCountOne(tier oath.IsolationTier, noCache bool, protected bool) bool {
	return noCache || protected || tier >= oath.Tier2
}

// CachePartitionRegistry verifies that distinct (tier, trustDomain) pairs never share
// overlapping physical cache directories.
type CachePartitionRegistry struct {
	mu   sync.Mutex
	dirs map[string]cacheOwner
}

type cacheOwner struct {
	tier        oath.IsolationTier
	trustDomain string
}

// NewCachePartitionRegistry constructs an empty registry.
func NewCachePartitionRegistry() *CachePartitionRegistry {
	return &CachePartitionRegistry{
		dirs: make(map[string]cacheOwner),
	}
}

// Register validates and records ownership of dir for (tier, trustDomain).
func (r *CachePartitionRegistry) Register(tier oath.IsolationTier, trustDomain, dir string, ciMode, noCache bool) error {
	if err := ValidateCacheConfig(tier, trustDomain, dir, ciMode, noCache); err != nil {
		return err
	}
	if dir == "" {
		return nil
	}
	clean := filepath.Clean(dir)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		clean = filepath.Clean(resolved)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	for existingDir, owner := range r.dirs {
		if owner.tier == tier && owner.trustDomain == trustDomain {
			continue
		}
		if clean == existingDir || isSubpath(clean, existingDir) || isSubpath(existingDir, clean) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cache path %q for (tier=%d, domain=%s) overlaps with %q for (tier=%d, domain=%s)",
					clean, tier, trustDomain, existingDir, owner.tier, owner.trustDomain),
				false,
				nil,
			)
		}
	}
	r.dirs[clean] = cacheOwner{tier: tier, trustDomain: trustDomain}
	return nil
}

func isSubpath(path, base string) bool {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isLocalUserCachePath(cleanDir string) bool {
	lower := strings.ToLower(cleanDir)
	if strings.Contains(lower, "/.cache") || strings.Contains(lower, "/appdata/local") {
		return true
	}
	if strings.Contains(lower, "/go/pkg/mod") || strings.Contains(lower, "/library/caches") {
		return true
	}
	if strings.HasPrefix(lower, "/home/") || strings.HasPrefix(lower, "/users/") || strings.HasPrefix(lower, "/root/.") {
		return true
	}
	if ucd, err := os.UserCacheDir(); err == nil && ucd != "" {
		cleanUCD := strings.ToLower(filepath.Clean(ucd))
		if lower == cleanUCD || strings.HasPrefix(lower, cleanUCD+string(filepath.Separator)) {
			return true
		}
	}
	if home := os.Getenv("HOME"); home != "" {
		cleanHome := strings.ToLower(filepath.Clean(home))
		if strings.HasPrefix(lower, cleanHome+string(filepath.Separator)+".cache") {
			return true
		}
	}
	return false
}

func splitPathSegments(p string) []string {
	parts := strings.Split(filepath.ToSlash(p), "/")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
