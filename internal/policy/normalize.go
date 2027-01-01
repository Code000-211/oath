package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Code000-211/oath/pkg/oath"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// rejectDuplicateJSONKeys walks the JSON token stream recursively and rejects
// duplicate object keys at any nesting depth as well as trailing non-whitespace tokens.
func rejectDuplicateJSONKeys(raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"empty JSON input", false, nil)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := walkJSONValue(dec); err != nil {
		return err
	}
	// Ensure no trailing tokens exist.
	tok, err := dec.Token()
	if err != io.EOF {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("unexpected trailing JSON token %v", tok), false, err)
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			"invalid JSON syntax", false, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
					"invalid JSON object key", false, err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
					"JSON object key must be string", false, nil)
			}
			if _, dup := seen[key]; dup {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey,
					fmt.Sprintf("duplicate JSON key %q", key), false, nil)
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				"expected '}' closing JSON object", false, err)
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
				"expected ']' closing JSON array", false, err)
		}
	default:
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema,
			fmt.Sprintf("unexpected JSON delimiter %q", delim), false, nil)
	}
	return nil
}

// canonicalJSONDigest encodes v via json.Marshal, re-serializes objects with
// sorted keys (RFC 8785 key order for BMP/ASCII strings), and returns SHA-256 hex.
func canonicalJSONDigest(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	canon, err := canonicalizeJSON(raw)
	if err != nil {
		return "", err
	}
	return sha256Hex(canon), nil
}

func canonicalizeJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(x.String())
	case string:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return errors.New("unsupported canonical JSON value type")
	}
	return nil
}

// isAmbiguousOrEscapingPath returns true for empty, NUL-containing, control-char,
// absolute, backslash, drive-letter, UNC, double-slash, or "."/".." segment paths.
func isAmbiguousOrEscapingPath(relPath string) bool {
	if relPath == "" {
		return true
	}
	if strings.IndexByte(relPath, 0) >= 0 {
		return true
	}
	if !utf8.ValidString(relPath) {
		return true
	}
	if strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, `\`) {
		return true
	}
	if strings.ContainsRune(relPath, '\\') {
		return true
	}
	if hasDriveLetter(relPath) {
		return true
	}
	for _, r := range relPath {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	for _, seg := range strings.Split(relPath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func isEscapingSymlinkTarget(relPath, target string) bool {
	if target == "" || strings.IndexByte(target, 0) >= 0 {
		return true
	}
	if strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
		return true
	}
	if strings.ContainsRune(target, '\\') || hasDriveLetter(target) {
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

func hasDriveLetter(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) && s[1] == ':'
}

// canonicalFoldKey produces a case-folded, Unicode NFD-normalized key for
// cross-platform collision detection and case-insensitive rule matching.
func canonicalFoldKey(s string) string {
	nfd := toNFD(s)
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

func toNFD(s string) string {
	var runes []rune
	for _, r := range s {
		if r >= 0xAC00 && r <= 0xD7A3 {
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
	case 0x0327, 0x0328:
		return 202
	case 0x031B:
		return 216
	case 0x0323, 0x0324, 0x0325, 0x0326, 0x0331, 0x0332:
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

var latinDecomp = map[rune][]rune{
	0x00C0: {'A', 0x0300}, 0x00C1: {'A', 0x0301}, 0x00C2: {'A', 0x0302}, 0x00C3: {'A', 0x0303},
	0x00C4: {'A', 0x0308}, 0x00C5: {'A', 0x030A}, 0x00C7: {'C', 0x0327},
	0x00C8: {'E', 0x0300}, 0x00C9: {'E', 0x0301}, 0x00CA: {'E', 0x0302}, 0x00CB: {'E', 0x0308},
	0x00CC: {'I', 0x0300}, 0x00CD: {'I', 0x0301}, 0x00CE: {'I', 0x0302}, 0x00CF: {'I', 0x0308},
	0x00D1: {'N', 0x0303},
	0x00D2: {'O', 0x0300}, 0x00D3: {'O', 0x0301}, 0x00D4: {'O', 0x0302}, 0x00D5: {'O', 0x0303},
	0x00D6: {'O', 0x0308},
	0x00D9: {'U', 0x0300}, 0x00DA: {'U', 0x0301}, 0x00DB: {'U', 0x0302}, 0x00DC: {'U', 0x0308},
	0x00DD: {'Y', 0x0301},
	0x00E0: {'a', 0x0300}, 0x00E1: {'a', 0x0301}, 0x00E2: {'a', 0x0302}, 0x00E3: {'a', 0x0303},
	0x00E4: {'a', 0x0308}, 0x00E5: {'a', 0x030A}, 0x00E7: {'c', 0x0327},
	0x00E8: {'e', 0x0300}, 0x00E9: {'e', 0x0301}, 0x00EA: {'e', 0x0302}, 0x00EB: {'e', 0x0308},
	0x00EC: {'i', 0x0300}, 0x00ED: {'i', 0x0301}, 0x00EE: {'i', 0x0302}, 0x00EF: {'i', 0x0308},
	0x00F1: {'n', 0x0303},
	0x00F2: {'o', 0x0300}, 0x00F3: {'o', 0x0301}, 0x00F4: {'o', 0x0302}, 0x00F5: {'o', 0x0303},
	0x00F6: {'o', 0x0308},
	0x00F9: {'u', 0x0300}, 0x00FA: {'u', 0x0301}, 0x00FB: {'u', 0x0302}, 0x00FC: {'u', 0x0308},
	0x00FD: {'y', 0x0301}, 0x00FF: {'y', 0x0308},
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
	0x1E0C: {'D', 0x0323}, 0x1E0D: {'d', 0x0323},
	0x1E24: {'H', 0x0323}, 0x1E25: {'h', 0x0323},
	0x1E62: {'S', 0x0323}, 0x1E63: {'s', 0x0323},
	0x1EB8: {'E', 0x0323}, 0x1EB9: {'e', 0x0323},
	0x1EBF: {'e', 0x0302, 0x0301}, 0x1EC7: {'e', 0x0302, 0x0323},
	0x212B: {'A', 0x030A},
}
