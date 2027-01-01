package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Code000-211/oath/pkg/oath"
)

const maxTier3WalkEntries = 10000

// ValidateCacheConfig enforces physical cache separation per (tier, trustDomain),
// rejects local user cache paths in CI, resolves symlinks along the longest existing
// ancestor before checking both lexical and real paths, rejects group/world-writable
// existing directories, enforces cold/empty or fully immutable read-only trees in
// Tier 3, and ensures --no-cache never reuses an existing populated build cache (P1-08, R62).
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

	// Resolve symlinks along the longest existing ancestor (rejecting dangling symlinks).
	resolvedDir, err := resolveLongestExistingPath(cleanDir)
	if err != nil {
		return err
	}

	// Reject local user cache paths in CI against BOTH lexical and resolved real paths.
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
		if isLocalUserCachePath(resolvedDir) {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cache symlink target %q resolves to forbidden local user cache path in CI mode", resolvedDir),
				false,
				nil,
			)
		}
	}

	// Enforce physical path partitioning by isolation tier and trust domain on BOTH
	// lexical and resolved real paths (blocks symlinked dirs/parents aliasing tiers/domains).
	if err := validateTierAndDomainPartition(cleanDir, tier, trustDomain); err != nil {
		return err
	}
	if resolvedDir != cleanDir {
		if err := validateTierAndDomainPartition(resolvedDir, tier, trustDomain); err != nil {
			return err
		}
	}

	// Validate existing cache directory permissions and Tier 3 / noCache requirements.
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
		// Reject group- or world-writable cache directories (P1-08).
		if info.Mode().Perm()&0o022 != 0 {
			return oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cache directory %q has insecure writable permissions %04o (group/world write forbidden)", cleanDir, info.Mode().Perm()),
				false,
				nil,
			)
		}

		if tier == oath.Tier3 || noCache {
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
				if noCache {
					return oath.NewGateError(
						oath.StatusPolicyViolation,
						oath.ReasonCacheIsolationViolation,
						fmt.Sprintf("--no-cache requires a cold/empty cache directory, but %q is non-empty", cleanDir),
						false,
						nil,
					)
				}
				if tier == oath.Tier3 {
					if err := verifyTier3ImmutableTree(resolvedDir, info); err != nil {
						return err
					}
				}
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

	return nil
}

func validateTierAndDomainPartition(path string, tier oath.IsolationTier, trustDomain string) error {
	segments := splitPathSegments(path)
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
					fmt.Sprintf("cache directory %q crosses isolation tier boundary (expected tier %d, found %q)", path, tier, seg),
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
			fmt.Sprintf("cache directory %q is not physically partitioned for isolation tier %d (expected segment %q or %q)", path, tier, wantTierA, wantTierB),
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
			fmt.Sprintf("cache directory %q is not physically partitioned for trust domain %q", path, trustDomain),
			false,
			nil,
		)
	}
	return nil
}

// resolveLongestExistingPath resolves symlinks along the longest existing ancestor
// of cleanDir, joining any non-existent trailing components back onto the resolved
// real path. Dangling symlinks are rejected as cache isolation violations.
func resolveLongestExistingPath(cleanDir string) (string, error) {
	cur := filepath.Clean(cleanDir)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			full := filepath.Clean(resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				full = filepath.Join(full, tail[i])
			}
			return full, nil
		}
		if !os.IsNotExist(err) {
			return "", oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cannot resolve cache path %q: %v", cleanDir, err),
				false,
				err,
			)
		}
		// Reject dangling symlinks rather than falling through to parent.
		if fi, lerr := os.Lstat(cur); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", oath.NewGateError(
				oath.StatusPolicyViolation,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cache path %q contains dangling symlink %q", cleanDir, cur),
				false,
				err,
			)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cannot resolve root ancestor for cache path %q: %v", cleanDir, err),
				false,
				err,
			)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// verifyTier3ImmutableTree checks that root and every descendant directory/file
// (bounded to maxTier3WalkEntries) is read-only (mode&0o222 == 0) with no symlinks.
func verifyTier3ImmutableTree(root string, rootInfo os.FileInfo) error {
	if rootInfo.Mode().Perm()&0o222 != 0 {
		return oath.NewGateError(
			oath.StatusPolicyViolation,
			oath.ReasonCacheIsolationViolation,
			fmt.Sprintf("Tier 3 requires cold/empty cache or immutable read-only base, but %q is writable and non-empty", root),
			false,
			nil,
		)
	}

	stack := []string{root}
	seen := 0
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		entries, err := os.ReadDir(dir)
		if err != nil {
			return oath.NewGateError(
				oath.StatusInconclusive,
				oath.ReasonCacheIsolationViolation,
				fmt.Sprintf("cannot inspect Tier 3 cache directory %q: %v", dir, err),
				false,
				err,
			)
		}
		for _, ent := range entries {
			seen++
			if seen > maxTier3WalkEntries {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("Tier 3 immutable cache %q exceeds maximum entry walk limit (%d)", root, maxTier3WalkEntries),
					false,
					nil,
				)
			}
			full := filepath.Join(dir, ent.Name())
			info, err := os.Lstat(full)
			if err != nil {
				return oath.NewGateError(
					oath.StatusInconclusive,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("cannot stat Tier 3 cache entry %q: %v", full, err),
					false,
					err,
				)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("Tier 3 immutable cache forbids symlink entry %q", full),
					false,
					nil,
				)
			}
			if info.Mode().Perm()&0o222 != 0 {
				return oath.NewGateError(
					oath.StatusPolicyViolation,
					oath.ReasonCacheIsolationViolation,
					fmt.Sprintf("Tier 3 immutable cache contains writable entry %q (mode %04o)", full, info.Mode().Perm()),
					false,
					nil,
				)
			}
			if info.IsDir() {
				stack = append(stack, full)
			}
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
	clean, err := resolveLongestExistingPath(filepath.Clean(dir))
	if err != nil {
		return err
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
