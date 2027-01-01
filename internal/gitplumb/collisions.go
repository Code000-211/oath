package gitplumb

import (
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxSymlinkHops = 40

// IsEscapingRelPath reports whether rawPath is empty, absolute, contains NUL,
// contains invalid UTF-8, Windows drive letters or backslashes, or has "." / ".." / empty segments.
func IsEscapingRelPath(rawPath string) bool {
	return isEscapingRelPath(rawPath)
}

// IsEscapingSymlinkTarget reports whether a symlink target at relPath escapes root.
func IsEscapingSymlinkTarget(relPath, target string) bool {
	return isEscapingSymlinkTarget(relPath, target)
}

// ValidateSymlinkTree performs tree-wide component-by-component iterative symlink
// resolution across all symlinks in a tree or archive (max 40 hops, cycle detection,
// escaping-root rejection).
func ValidateSymlinkTree(symlinks map[string]string) (badPath, badTarget, detail string, ok bool) {
	return validateSymlinkTree(symlinks)
}

// CanonicalCollisionKey normalizes a path for cross-platform case-folding,
// Windows trailing dot/space equivalence, and Unicode NFC/NFD collision detection.
func CanonicalCollisionKey(rawPath string) string {
	return canonicalCollisionKey(rawPath)
}

// IsValidGitRefName checks ref against git-check-ref-format rules (at least two
// slash-separated components, no control chars, no "..", no "@{", no ".lock" suffix,
// no leading/trailing "." or "/", no "//", no spaces/~^:?*[\).
func IsValidGitRefName(ref string) bool {
	if ref == "" || !utf8.ValidString(ref) {
		return false
	}
	if strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") {
		return false
	}
	if strings.Contains(ref, "//") || strings.Contains(ref, "..") || strings.Contains(ref, "@{") || ref == "@" {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		}
	}
	parts := strings.Split(ref, "/")
	if len(parts) < 2 {
		return false
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".") {
			return false
		}
		if strings.HasSuffix(strings.ToLower(seg), ".lock") {
			return false
		}
	}
	return true
}

// isEscapingRelPath reports whether rawPath is empty, absolute, contains NUL,
// contains invalid UTF-8, Windows drive letters or backslashes, or has "." / ".." / empty segments.
func isEscapingRelPath(rawPath string) bool {
	if rawPath == "" {
		return true
	}
	if !utf8.ValidString(rawPath) {
		return true
	}
	if strings.IndexByte(rawPath, 0) >= 0 {
		return true
	}
	if strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, `\`) {
		return true
	}
	if strings.ContainsRune(rawPath, '\\') {
		return true
	}
	if hasDriveLetter(rawPath) {
		return true
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// isEscapingSymlinkTarget checks whether a symlink target at relPath escapes the
// checkout root or targets an absolute/drive/UNC location.
func isEscapingSymlinkTarget(relPath, target string) bool {
	if target == "" {
		return true
	}
	if strings.IndexByte(target, 0) >= 0 {
		return true
	}
	if strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
		return true
	}
	if hasDriveLetter(target) {
		return true
	}
	// Reject backslashes in symlink targets to avoid cross-platform traversal differences.
	if strings.ContainsRune(target, '\\') {
		return true
	}

	baseDir := path.Dir(relPath)
	if baseDir == "." {
		baseDir = ""
	}
	var stack []string
	if baseDir != "" {
		for _, seg := range strings.Split(baseDir, "/") {
			if seg != "" && seg != "." {
				stack = append(stack, seg)
			}
		}
	}
	for _, seg := range strings.Split(target, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return true
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, seg)
		}
	}
	return false
}

// validateSymlinkTree performs tree-wide iterative symlink resolution across all
// symlinks in the tree (max 40 hops, cycle detection, escaping-root rejection).
func validateSymlinkTree(symlinks map[string]string) (badPath, badTarget, detail string, ok bool) {
	if len(symlinks) == 0 {
		return "", "", "", true
	}
	byFold := make(map[string]string, len(symlinks))
	paths := make([]string, 0, len(symlinks))
	for p, tgt := range symlinks {
		paths = append(paths, p)
		byFold[canonicalCollisionKey(p)] = tgt
		if isEscapingSymlinkTarget(p, tgt) {
			return p, tgt, "escaping symlink target", false
		}
	}
	// Deterministic check order without importing sort (simple insertion sort? No, let's sort via helper).
	sortStrings(paths)

	for _, startPath := range paths {
		startTarget := symlinks[startPath]
		var cur []string
		baseDir := path.Dir(startPath)
		if baseDir != "." && baseDir != "" {
			for _, seg := range strings.Split(baseDir, "/") {
				if seg != "" && seg != "." {
					cur = append(cur, seg)
				}
			}
		}
		rem := make([]string, 0, 8)
		for _, seg := range strings.Split(startTarget, "/") {
			if seg != "" && seg != "." {
				rem = append(rem, seg)
			}
		}
		hops := 0
		for len(rem) > 0 {
			seg := rem[0]
			rem = rem[1:]
			switch seg {
			case "", ".":
				continue
			case "..":
				if len(cur) == 0 {
					return startPath, startTarget, "chained symlink escapes repository root", false
				}
				cur = cur[:len(cur)-1]
			default:
				cur = append(cur, seg)
				cand := strings.Join(cur, "/")
				if tgt, isLink := byFold[canonicalCollisionKey(cand)]; isLink {
					hops++
					if hops > maxSymlinkHops {
						return startPath, startTarget, "symlink chain exceeded maximum hop limit (cycle or excessive depth)", false
					}
					if isEscapingSymlinkTarget(cand, tgt) {
						return startPath, startTarget, "chained symlink references escaping target", false
					}
					cur = cur[:len(cur)-1]
					tSegs := strings.Split(tgt, "/")
					next := make([]string, 0, len(tSegs)+len(rem))
					for _, ts := range tSegs {
						if ts != "" && ts != "." {
							next = append(next, ts)
						}
					}
					next = append(next, rem...)
					if len(next) > 4096 {
						return startPath, startTarget, "symlink expansion exceeded maximum path length", false
					}
					rem = next
				}
			}
		}
	}
	return "", "", "", true
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		key := s[i]
		j := i - 1
		for j >= 0 && s[j] > key {
			s[j+1] = s[j]
			j--
		}
		s[j+1] = key
	}
}

func trimTrailingDotsSpacesPath(rawPath string) string {
	segs := strings.Split(rawPath, "/")
	for i, seg := range segs {
		segs[i] = strings.TrimRight(seg, ". ")
	}
	return strings.Join(segs, "/")
}

func hasDriveLetter(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) && s[1] == ':'
}

// canonicalCollisionKey normalizes a path for cross-platform case-folding,
// Windows trailing dot/space equivalence, and Unicode NFC/NFD collision detection
// using pure Go stdlib.
func canonicalCollisionKey(rawPath string) string {
	norm := trimTrailingDotsSpacesPath(rawPath)
	nfd := toNFD(norm)
	var b strings.Builder
	b.Grow(len(nfd))
	for _, r := range nfd {
		switch r {
		case 'ß', 'ẞ':
			b.WriteString("ss")
		case 'ς':
			b.WriteRune('σ')
		default:
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// toNFD decomposes common precomposed Unicode characters (Latin-1, Latin Ext-A,
// Hangul syllables, and common combining marks) and orders consecutive combining
// marks by canonical combining class (CCC).
func toNFD(s string) string {
	var runes []rune
	for _, r := range s {
		if r >= 0xAC00 && r <= 0xD7A3 {
			// Algorithmic Hangul syllable decomposition (Unicode §3.12).
			sIndex := r - 0xAC00
			l := 0x1100 + sIndex/588
			v := 0x1161 + (sIndex%588)/28
			t := sIndex % 28
			runes = append(runes, l, v)
			if t > 0 {
				runes = append(runes, 0x11A7+t)
			}
			continue
		}
		if dec, ok := latinDecomp[r]; ok {
			runes = append(runes, dec...)
			continue
		}
		runes = append(runes, r)
	}
	// Canonical ordering of combining marks (insertion sort by CCC).
	for i := 1; i < len(runes); i++ {
		cc := combiningClass(runes[i])
		if cc == 0 {
			continue
		}
		for j := i; j > 0 && combiningClass(runes[j-1]) > cc; j-- {
			runes[j-1], runes[j] = runes[j], runes[j-1]
		}
	}
	return string(runes)
}

func combiningClass(r rune) int {
	switch r {
	case 0x0327, 0x0328: // cedilla, ogonek
		return 202
	case 0x031B: // horn
		return 216
	case 0x0323, 0x0324, 0x0325, 0x0326, 0x0331, 0x0332: // dot/ring/comma/macron/line below
		return 220
	case 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0x0306, 0x0307, 0x0308, 0x0309,
		0x030A, 0x030B, 0x030C, 0x030F, 0x0311, 0x0313, 0x0314, 0x0342:
		return 230
	default:
		if r >= 0x0300 && r <= 0x036F {
			return 230
		}
		return 0
	}
}

// latinDecomp covers Latin-1 Supplement (U+00C0..U+00FF) and Latin Extended-A
// (U+0100..U+017F) precomposed characters commonly causing NFC/NFD collisions.
var latinDecomp = map[rune][]rune{
	// Uppercase Latin-1
	0x00C0: {'A', 0x0300}, 0x00C1: {'A', 0x0301}, 0x00C2: {'A', 0x0302}, 0x00C3: {'A', 0x0303},
	0x00C4: {'A', 0x0308}, 0x00C5: {'A', 0x030A}, 0x00C7: {'C', 0x0327},
	0x00C8: {'E', 0x0300}, 0x00C9: {'E', 0x0301}, 0x00CA: {'E', 0x0302}, 0x00CB: {'E', 0x0308},
	0x00CC: {'I', 0x0300}, 0x00CD: {'I', 0x0301}, 0x00CE: {'I', 0x0302}, 0x00CF: {'I', 0x0308},
	0x00D1: {'N', 0x0303},
	0x00D2: {'O', 0x0300}, 0x00D3: {'O', 0x0301}, 0x00D4: {'O', 0x0302}, 0x00D5: {'O', 0x0303},
	0x00D6: {'O', 0x0308},
	0x00D9: {'U', 0x0300}, 0x00DA: {'U', 0x0301}, 0x00DB: {'U', 0x0302}, 0x00DC: {'U', 0x0308},
	0x00DD: {'Y', 0x0301},
	// Lowercase Latin-1
	0x00E0: {'a', 0x0300}, 0x00E1: {'a', 0x0301}, 0x00E2: {'a', 0x0302}, 0x00E3: {'a', 0x0303},
	0x00E4: {'a', 0x0308}, 0x00E5: {'a', 0x030A}, 0x00E7: {'c', 0x0327},
	0x00E8: {'e', 0x0300}, 0x00E9: {'e', 0x0301}, 0x00EA: {'e', 0x0302}, 0x00EB: {'e', 0x0308},
	0x00EC: {'i', 0x0300}, 0x00ED: {'i', 0x0301}, 0x00EE: {'i', 0x0302}, 0x00EF: {'i', 0x0308},
	0x00F1: {'n', 0x0303},
	0x00F2: {'o', 0x0300}, 0x00F3: {'o', 0x0301}, 0x00F4: {'o', 0x0302}, 0x00F5: {'o', 0x0303},
	0x00F6: {'o', 0x0308},
	0x00F9: {'u', 0x0300}, 0x00FA: {'u', 0x0301}, 0x00FB: {'u', 0x0302}, 0x00FC: {'u', 0x0308},
	0x00FD: {'y', 0x0301}, 0x00FF: {'y', 0x0308},
	// Latin Extended-A
	0x0100: {'A', 0x0304}, 0x0101: {'a', 0x0304}, 0x0102: {'A', 0x0306}, 0x0103: {'a', 0x0306},
	0x0104: {'A', 0x0328}, 0x0105: {'a', 0x0328}, 0x0106: {'C', 0x0301}, 0x0107: {'c', 0x0301},
	0x0108: {'C', 0x0302}, 0x0109: {'c', 0x0302}, 0x010A: {'C', 0x0307}, 0x010B: {'c', 0x0307},
	0x010C: {'C', 0x030C}, 0x010D: {'c', 0x030C}, 0x010E: {'D', 0x030C}, 0x010F: {'d', 0x030C},
	0x0112: {'E', 0x0304}, 0x0113: {'e', 0x0304}, 0x0114: {'E', 0x0306}, 0x0115: {'e', 0x0306},
	0x0116: {'E', 0x0307}, 0x0117: {'e', 0x0307}, 0x0118: {'E', 0x0328}, 0x0119: {'e', 0x0328},
	0x011A: {'E', 0x030C}, 0x011B: {'e', 0x030C}, 0x011C: {'G', 0x0302}, 0x011D: {'g', 0x0302},
	0x011E: {'G', 0x0306}, 0x011F: {'g', 0x0306}, 0x0120: {'G', 0x0307}, 0x0121: {'g', 0x0307},
	0x0122: {'G', 0x0327}, 0x0123: {'g', 0x0327}, 0x0124: {'H', 0x0302}, 0x0125: {'h', 0x0302},
	0x0128: {'I', 0x0303}, 0x0129: {'i', 0x0303}, 0x012A: {'I', 0x0304}, 0x012B: {'i', 0x0304},
	0x012C: {'I', 0x0306}, 0x012D: {'i', 0x0306}, 0x012E: {'I', 0x0328}, 0x012F: {'i', 0x0328},
	0x0130: {'I', 0x0307}, 0x0134: {'J', 0x0302}, 0x0135: {'j', 0x0302},
	0x0136: {'K', 0x0327}, 0x0137: {'k', 0x0327}, 0x0139: {'L', 0x0301}, 0x013A: {'l', 0x0301},
	0x013B: {'L', 0x0327}, 0x013C: {'l', 0x0327}, 0x013D: {'L', 0x030C}, 0x013E: {'l', 0x030C},
	0x0143: {'N', 0x0301}, 0x0144: {'n', 0x0301}, 0x0145: {'N', 0x0327}, 0x0146: {'n', 0x0327},
	0x0147: {'N', 0x030C}, 0x0148: {'n', 0x030C}, 0x014C: {'O', 0x0304}, 0x014D: {'o', 0x0304},
	0x014E: {'O', 0x0306}, 0x014F: {'o', 0x0306}, 0x0150: {'O', 0x030B}, 0x0151: {'o', 0x030B},
	0x0154: {'R', 0x0301}, 0x0155: {'r', 0x0301}, 0x0156: {'R', 0x0327}, 0x0157: {'r', 0x0327},
	0x0158: {'R', 0x030C}, 0x0159: {'r', 0x030C}, 0x015A: {'S', 0x0301}, 0x015B: {'s', 0x0301},
	0x015C: {'S', 0x0302}, 0x015D: {'s', 0x0302}, 0x015E: {'S', 0x0327}, 0x015F: {'s', 0x0327},
	0x0160: {'S', 0x030C}, 0x0161: {'s', 0x030C}, 0x0162: {'T', 0x0327}, 0x0163: {'t', 0x0327},
	0x0164: {'T', 0x030C}, 0x0165: {'t', 0x030C}, 0x0168: {'U', 0x0303}, 0x0169: {'u', 0x0303},
	0x016A: {'U', 0x0304}, 0x016B: {'u', 0x0304}, 0x016C: {'U', 0x0306}, 0x016D: {'u', 0x0306},
	0x016E: {'U', 0x030A}, 0x016F: {'u', 0x030A}, 0x0170: {'U', 0x030B}, 0x0171: {'u', 0x030B},
	0x0172: {'U', 0x0328}, 0x0173: {'u', 0x0328}, 0x0174: {'W', 0x0302}, 0x0175: {'w', 0x0302},
	0x0176: {'Y', 0x0302}, 0x0177: {'y', 0x0302}, 0x0178: {'Y', 0x0308}, 0x0179: {'Z', 0x0301},
	0x017A: {'z', 0x0301}, 0x017B: {'Z', 0x0307}, 0x017C: {'z', 0x0307}, 0x017D: {'Z', 0x030C},
	0x017E: {'z', 0x030C},
	// Common combining-below / extended
	0x1E0C: {'D', 0x0323}, 0x1E0D: {'d', 0x0323},
	0x1E24: {'H', 0x0323}, 0x1E25: {'h', 0x0323},
	0x1E62: {'S', 0x0323}, 0x1E63: {'s', 0x0323},
	0x1EB8: {'E', 0x0323}, 0x1EB9: {'e', 0x0323},
	0x1EBF: {'e', 0x0302, 0x0301}, 0x1EC7: {'e', 0x0302, 0x0323},
	0x212B: {'A', 0x030A}, // Angstrom sign -> A + ring above
}
