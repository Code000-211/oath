package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Code000-211/oath/pkg/oath"
)

const maxJSONNestingDepth = 512

type jsonKind int

const (
	kindNull jsonKind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

type jsonMember struct {
	key string
	val jsonNode
}

type jsonNode struct {
	kind    jsonKind
	boolVal bool
	numRaw  string
	strVal  string
	arrVal  []jsonNode
	objVal  []jsonMember
}

type strictJSONParser struct {
	data []byte
	pos  int
}

// RejectDuplicateKeys parses raw as a single strict RFC 8259 JSON value and
// rejects duplicate object keys at any nesting depth before map/struct decoding.
// It also rejects invalid UTF-8, unpaired UTF-16 surrogates, and trailing garbage.
func RejectDuplicateKeys(raw []byte) error {
	if !utf8.Valid(raw) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid UTF-8 in JSON input", false, nil)
	}
	p := &strictJSONParser{data: raw}
	if _, err := p.parseValue(0); err != nil {
		return err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("trailing data after JSON value at byte offset %d", p.pos), false, nil)
	}
	return nil
}

// CanonicalizeJSON validates raw JSON (rejecting duplicate keys, invalid UTF-8,
// unpaired surrogates, non-finite numbers, and trailing garbage) and emits
// strict RFC 8785 JSON Canonicalization Scheme (JCS) bytes.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid UTF-8 in JSON input", false, nil)
	}
	p := &strictJSONParser{data: raw}
	node, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("trailing data after JSON value at byte offset %d", p.pos), false, nil)
	}
	var buf bytes.Buffer
	buf.Grow(len(raw))
	if err := writeCanonicalNode(&buf, node); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeStrictJSON rejects duplicate keys (including case-variant collisions
// against Go struct fields), unknown fields, non-exact-case field names, and
// trailing garbage before decoding raw into dst (P0-02, R46).
func DecodeStrictJSON(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid UTF-8 in JSON input", false, nil)
	}
	p := &strictJSONParser{data: raw}
	node, err := p.parseValue(0)
	if err != nil {
		return err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("trailing data after JSON value at byte offset %d", p.pos), false, nil)
	}
	if dst != nil {
		if err := validateExactKeysForType(node, reflect.TypeOf(dst)); err != nil {
			return err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "strict JSON decode failed", false, err)
	}
	// Confirm there is no trailing JSON value.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing tokens after JSON document", false, err)
	}
	return nil
}

// DecodeExternalJSON decodes external API JSON (such as GitHub/Forgejo responses)
// where unknown forward-compatible fields are permitted, while strictly rejecting:
//   - exact duplicate keys at any depth
//   - case-colliding duplicate keys (e.g. "type" + "TYPE") in ANY JSON object
//   - non-exact-case keys matching known struct fields in dst (preventing Go's
//     case-insensitive encoding/json struct matching from accepting "TYPE" for "type")
//   - invalid UTF-8, unpaired UTF-16 surrogates, and trailing data.
func DecodeExternalJSON(raw []byte, dst any) error {
	if !utf8.Valid(raw) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid UTF-8 in JSON input", false, nil)
	}
	p := &strictJSONParser{data: raw}
	node, err := p.parseValue(0)
	if err != nil {
		return err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("trailing data after JSON value at byte offset %d", p.pos), false, nil)
	}
	if err := rejectCaseCollidingKeysNode(node); err != nil {
		return err
	}
	if dst != nil {
		if err := validateExactKnownKeysForType(node, reflect.TypeOf(dst)); err != nil {
			return err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "external JSON decode failed", false, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "trailing tokens after JSON document", false, err)
	}
	return nil
}

func rejectCaseCollidingKeysNode(node jsonNode) error {
	switch node.kind {
	case kindArray:
		for _, elem := range node.arrVal {
			if err := rejectCaseCollidingKeysNode(elem); err != nil {
				return err
			}
		}
	case kindObject:
		seenFold := make(map[string]string, len(node.objVal))
		for _, m := range node.objVal {
			lower := strings.ToLower(m.key)
			if prev, dup := seenFold[lower]; dup {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey, fmt.Sprintf("case-colliding duplicate JSON keys %q and %q", prev, m.key), false, nil)
			}
			seenFold[lower] = m.key
			if err := rejectCaseCollidingKeysNode(m.val); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateExactKnownKeysForType(node jsonNode, t reflect.Type) error {
	if t == nil || node.kind == kindNull {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == jsonRawMessageType {
		return nil
	}
	if t.Implements(jsonUnmarshalerType) || reflect.PointerTo(t).Implements(jsonUnmarshalerType) {
		return nil
	}
	switch t.Kind() {
	case reflect.Interface:
		return nil
	case reflect.Slice, reflect.Array:
		if node.kind != kindArray {
			return nil
		}
		elemType := t.Elem()
		for _, elem := range node.arrVal {
			if err := validateExactKnownKeysForType(elem, elemType); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if node.kind != kindObject {
			return nil
		}
		valType := t.Elem()
		for _, m := range node.objVal {
			if err := validateExactKnownKeysForType(m.val, valType); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
		if node.kind != kindObject {
			return nil
		}
		fields := structJSONFields(t)
		lowerFields := make(map[string]string, len(fields))
		for exactName := range fields {
			lowerFields[strings.ToLower(exactName)] = exactName
		}
		for _, m := range node.objVal {
			if ft, exactOK := fields[m.key]; exactOK {
				if err := validateExactKnownKeysForType(m.val, ft); err != nil {
					return err
				}
				continue
			}
			if exactName, ciMatch := lowerFields[strings.ToLower(m.key)]; ciMatch {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey, fmt.Sprintf("non-exact-case JSON key %q collides with struct field %q on %s", m.key, exactName, t.Name()), false, nil)
			}
		}
		return nil
	default:
		return nil
	}
}

var (
	jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()
	jsonRawMessageType  = reflect.TypeOf(json.RawMessage(nil))
)

// validateExactKeysForType prevents Go's encoding/json case-insensitive struct
// field matching from allowing "DOMAIN_VERDICT" to match or overwrite "domain_verdict" (P0-02).
func validateExactKeysForType(node jsonNode, t reflect.Type) error {
	if t == nil || node.kind == kindNull {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == jsonRawMessageType {
		return nil
	}
	// Custom json.Unmarshaler types (e.g. time.Time, oath.Counter, oath.NullableError) handle their own syntax.
	if t.Implements(jsonUnmarshalerType) || reflect.PointerTo(t).Implements(jsonUnmarshalerType) {
		return nil
	}
	switch t.Kind() {
	case reflect.Interface:
		return nil
	case reflect.Slice, reflect.Array:
		if node.kind != kindArray {
			return nil
		}
		elemType := t.Elem()
		for _, elem := range node.arrVal {
			if err := validateExactKeysForType(elem, elemType); err != nil {
				return err
			}
		}
		return nil
	case reflect.Map:
		if node.kind != kindObject {
			return nil
		}
		valType := t.Elem()
		for _, m := range node.objVal {
			if err := validateExactKeysForType(m.val, valType); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
		if node.kind != kindObject {
			return nil
		}
		fields := structJSONFields(t)
		seenFold := make(map[string]string, len(node.objVal))
		for _, m := range node.objVal {
			lower := strings.ToLower(m.key)
			if prev, dup := seenFold[lower]; dup {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey, fmt.Sprintf("case-colliding duplicate JSON keys %q and %q", prev, m.key), false, nil)
			}
			seenFold[lower] = m.key

			ft, exactOK := fields[m.key]
			if !exactOK {
				return oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unknown or non-exact-case JSON key %q for type %s", m.key, t.Name()), false, nil)
			}
			if err := validateExactKeysForType(m.val, ft); err != nil {
				return err
			}
		}
		return nil
	default:
		return nil
	}
}

func structJSONFields(t reflect.Type) map[string]reflect.Type {
	out := make(map[string]reflect.Type)
	collectStructJSONFields(t, out)
	return out
}

func collectStructJSONFields(t reflect.Type, out map[string]reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() && !sf.Anonymous {
			continue
		}
		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if sf.Anonymous && name == "" {
			ft := sf.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				collectStructJSONFields(ft, out)
				continue
			}
		}
		if !sf.IsExported() {
			continue
		}
		if name == "" {
			name = sf.Name
		}
		out[name] = sf.Type
	}
}

// SHA256Canonical marshals v as JSON, canonicalizes it per RFC 8785 (rejecting
// duplicate keys), and returns the lowercase hex SHA-256 digest.
func SHA256Canonical(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "marshal for canonical hash failed", false, err)
	}
	canon, err := CanonicalizeJSON(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

func (p *strictJSONParser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *strictJSONParser) parseValue(depth int) (jsonNode, error) {
	if depth > maxJSONNestingDepth {
		return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "JSON nesting depth limit exceeded", false, nil)
	}
	p.skipWS()
	if p.pos >= len(p.data) {
		return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unexpected end of JSON input", false, nil)
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		s, err := p.parseString()
		if err != nil {
			return jsonNode{}, err
		}
		return jsonNode{kind: kindString, strVal: s}, nil
	case 't':
		if bytes.HasPrefix(p.data[p.pos:], []byte("true")) {
			p.pos += 4
			return jsonNode{kind: kindBool, boolVal: true}, nil
		}
	case 'f':
		if bytes.HasPrefix(p.data[p.pos:], []byte("false")) {
			p.pos += 5
			return jsonNode{kind: kindBool, boolVal: false}, nil
		}
	case 'n':
		if bytes.HasPrefix(p.data[p.pos:], []byte("null")) {
			p.pos += 4
			return jsonNode{kind: kindNull}, nil
		}
	default:
		c := p.data[p.pos]
		if c == '-' || (c >= '0' && c <= '9') {
			raw, err := p.parseNumber()
			if err != nil {
				return jsonNode{}, err
			}
			return jsonNode{kind: kindNumber, numRaw: raw}, nil
		}
	}
	return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid JSON token at byte offset %d", p.pos), false, nil)
}

func (p *strictJSONParser) parseObject(depth int) (jsonNode, error) {
	p.pos++ // consume '{'
	p.skipWS()
	node := jsonNode{kind: kindObject}
	if p.pos >= len(p.data) {
		return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unterminated JSON object", false, nil)
	}
	if p.data[p.pos] == '}' {
		p.pos++
		return node, nil
	}
	seen := make(map[string]struct{})
	for {
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("expected JSON object key string at byte offset %d", p.pos), false, nil)
		}
		key, err := p.parseString()
		if err != nil {
			return jsonNode{}, err
		}
		if _, dup := seen[key]; dup {
			return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonDuplicateJSONKey, fmt.Sprintf("duplicate JSON object key %q", key), false, nil)
		}
		seen[key] = struct{}{}
		p.skipWS()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("expected ':' after object key at byte offset %d", p.pos), false, nil)
		}
		p.pos++
		val, err := p.parseValue(depth)
		if err != nil {
			return jsonNode{}, err
		}
		node.objVal = append(node.objVal, jsonMember{key: key, val: val})
		p.skipWS()
		if p.pos >= len(p.data) {
			return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unterminated JSON object", false, nil)
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return node, nil
		default:
			return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("expected ',' or '}' in object at byte offset %d", p.pos), false, nil)
		}
	}
}

func (p *strictJSONParser) parseArray(depth int) (jsonNode, error) {
	p.pos++ // consume '['
	p.skipWS()
	node := jsonNode{kind: kindArray}
	if p.pos >= len(p.data) {
		return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unterminated JSON array", false, nil)
	}
	if p.data[p.pos] == ']' {
		p.pos++
		return node, nil
	}
	for {
		val, err := p.parseValue(depth)
		if err != nil {
			return jsonNode{}, err
		}
		node.arrVal = append(node.arrVal, val)
		p.skipWS()
		if p.pos >= len(p.data) {
			return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unterminated JSON array", false, nil)
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return node, nil
		default:
			return jsonNode{}, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("expected ',' or ']' in array at byte offset %d", p.pos), false, nil)
		}
	}
}

func (p *strictJSONParser) parseString() (string, error) {
	p.pos++ // consume opening '"'
	var buf strings.Builder
	for p.pos < len(p.data) {
		b := p.data[p.pos]
		if b == '"' {
			p.pos++
			return buf.String(), nil
		}
		if b < 0x20 {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("unescaped control character 0x%02x in JSON string", b), false, nil)
		}
		if b == '\\' {
			p.pos++
			if p.pos >= len(p.data) {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unterminated escape in JSON string", false, nil)
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				buf.WriteByte(esc)
			case 'b':
				buf.WriteByte('\b')
			case 'f':
				buf.WriteByte('\f')
			case 'n':
				buf.WriteByte('\n')
			case 'r':
				buf.WriteByte('\r')
			case 't':
				buf.WriteByte('\t')
			case 'u':
				r, err := p.parseUnicodeEscape()
				if err != nil {
					return "", err
				}
				buf.WriteRune(r)
			default:
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid escape sequence \\%c in JSON string", esc), false, nil)
			}
			continue
		}
		if b < utf8.RuneSelf {
			buf.WriteByte(b)
			p.pos++
		} else {
			r, size := utf8.DecodeRune(p.data[p.pos:])
			if r == utf8.RuneError && size == 1 {
				return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid UTF-8 sequence in JSON string", false, nil)
			}
			buf.WriteRune(r)
			p.pos += size
		}
	}
	return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unterminated JSON string", false, nil)
}

func (p *strictJSONParser) parseHex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "truncated \\u escape in JSON string", false, nil)
	}
	var v rune
	for i := 0; i < 4; i++ {
		c := p.data[p.pos+i]
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= rune(c - '0')
		case c >= 'a' && c <= 'f':
			v |= rune(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= rune(c-'A') + 10
		default:
			return 0, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid hex digit in \\u escape", false, nil)
		}
	}
	p.pos += 4
	return v, nil
}

func (p *strictJSONParser) parseUnicodeEscape() (rune, error) {
	r1, err := p.parseHex4()
	if err != nil {
		return 0, err
	}
	if utf16.IsSurrogate(r1) {
		if r1 >= 0xDC00 {
			return 0, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unpaired low UTF-16 surrogate in JSON string", false, nil)
		}
		if p.pos+2 > len(p.data) || p.data[p.pos] != '\\' || p.data[p.pos+1] != 'u' {
			return 0, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "unpaired high UTF-16 surrogate in JSON string", false, nil)
		}
		p.pos += 2
		r2, err := p.parseHex4()
		if err != nil {
			return 0, err
		}
		if r2 < 0xDC00 || r2 > 0xDFFF {
			return 0, oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid low UTF-16 surrogate pair in JSON string", false, nil)
		}
		return utf16.DecodeRune(r1, r2), nil
	}
	return r1, nil
}

func (p *strictJSONParser) parseNumber() (string, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.data) {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid JSON number", false, nil)
		}
	}
	if p.data[p.pos] == '0' {
		p.pos++
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		p.pos++
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid JSON number", false, nil)
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid fraction in JSON number", false, nil)
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.data) || p.data[p.pos] < '0' || p.data[p.pos] > '9' {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, "invalid exponent in JSON number", false, nil)
		}
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	}
	raw := string(p.data[start:p.pos])
	if _, err := formatJCSNumber(raw); err != nil {
		return "", err
	}
	return raw, nil
}

func writeCanonicalNode(buf *bytes.Buffer, node jsonNode) error {
	switch node.kind {
	case kindNull:
		buf.WriteString("null")
	case kindBool:
		if node.boolVal {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindNumber:
		s, err := formatJCSNumber(node.numRaw)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case kindString:
		writeJCSString(buf, node.strVal)
	case kindArray:
		buf.WriteByte('[')
		for i, elem := range node.arrVal {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalNode(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case kindObject:
		type keyed struct {
			member jsonMember
			u16    []uint16
		}
		items := make([]keyed, len(node.objVal))
		for i, m := range node.objVal {
			items[i] = keyed{
				member: m,
				u16:    utf16.Encode([]rune(m.key)),
			}
		}
		sort.Slice(items, func(i, j int) bool {
			return compareUTF16(items[i].u16, items[j].u16) < 0
		})
		buf.WriteByte('{')
		for i, item := range items {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, item.member.key)
			buf.WriteByte(':')
			if err := writeCanonicalNode(buf, item.member.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return errors.New("unknown JSON node kind")
	}
	return nil
}

func compareUTF16(a, b []uint16) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

// writeJCSString serializes s per RFC 8785 §3.2.2.2 (minimal escaping, lowercase hex).
func writeJCSString(buf *bytes.Buffer, s string) {
	const hexDigits = "0123456789abcdef"
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[r>>4])
				buf.WriteByte(hexDigits[r&0x0f])
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// formatJCSNumber formats a JSON number lexeme per RFC 8785 §3.2.2.3 (ES2019 Number::toString).
func formatJCSNumber(raw string) (string, error) {
	f, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		// Go's ParseFloat returns ErrRange for both overflow (-> ±Inf) and underflow (-> ±0).
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("non-finite JSON number %q", raw), false, err)
		}
		if f == 0 {
			return "0", nil
		}
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("invalid JSON number %q", raw), false, err)
	}
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return "", oath.NewGateError(oath.StatusPolicyViolation, oath.ReasonInvalidSignatureOrSchema, fmt.Sprintf("non-finite JSON number %q", raw), false, nil)
	}
	if f == 0 {
		return "0", nil
	}

	neg := f < 0
	absF := math.Abs(f)
	// strconv.FormatFloat with 'e', -1 produces exact shortest round-trip IEEE 754 digits.
	expStr := strconv.FormatFloat(absF, 'e', -1, 64)
	eIdx := strings.IndexByte(expStr, 'e')
	mant := expStr[:eIdx]
	exp, err := strconv.Atoi(expStr[eIdx+1:])
	if err != nil {
		return "", err
	}

	var digits string
	if dotIdx := strings.IndexByte(mant, '.'); dotIdx >= 0 {
		digits = mant[:dotIdx] + mant[dotIdx+1:]
	} else {
		digits = mant
	}
	// Strip any trailing zeros defensively (FormatFloat('e', -1) should already omit them).
	digits = strings.TrimRight(digits, "0")
	k := len(digits)
	// n satisfies absF = 0.<digits> * 10^n
	n := exp + 1

	var out strings.Builder
	if neg {
		out.WriteByte('-')
	}
	switch {
	case k <= n && n <= 21:
		out.WriteString(digits)
		out.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		out.WriteString(digits[:n])
		out.WriteByte('.')
		out.WriteString(digits[n:])
	case -6 < n && n <= 0:
		out.WriteString("0.")
		out.WriteString(strings.Repeat("0", -n))
		out.WriteString(digits)
	case k == 1:
		out.WriteString(digits)
		out.WriteByte('e')
		if n-1 >= 0 {
			out.WriteByte('+')
		}
		out.WriteString(strconv.Itoa(n - 1))
	default:
		out.WriteByte(digits[0])
		out.WriteByte('.')
		out.WriteString(digits[1:])
		out.WriteByte('e')
		if n-1 >= 0 {
			out.WriteByte('+')
		}
		out.WriteString(strconv.Itoa(n - 1))
	}
	return out.String(), nil
}
