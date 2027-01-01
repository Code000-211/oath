package receipt

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Code000-211/oath/pkg/oath"
)

func assertReasonCode(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error with reason %q, got nil", want)
	}
	var ge *oath.GateError
	if !errors.As(err, &ge) {
		t.Fatalf("expected *oath.GateError with reason %q, got %T: %v", want, err, err)
	}
	if ge.ReasonCode != want {
		t.Fatalf("reason code = %q, want %q (err=%v)", ge.ReasonCode, want, err)
	}
}

func TestRejectDuplicateKeys(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"top_level", `{"a":1,"a":2}`},
		{"nested_object", `{"outer":{"k":"v","k":"w"}}`},
		{"inside_array", `[{"x":1},{"y":2,"y":3}]`},
		{"escaped_vs_plain", `{"a":1,"\u0061":2}`},
		{"different_types", `{"a":null,"a":false}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := RejectDuplicateKeys([]byte(tc.raw))
			assertReasonCode(t, err, oath.ReasonDuplicateJSONKey)
		})
	}

	malformed := []struct {
		name string
		raw  []byte
	}{
		{"trailing_garbage", []byte(`{"a":1} true`)},
		{"trailing_comma", []byte(`{"a":1,}`)},
		{"invalid_utf8", []byte{'"', 0xff, 0xfe, '"'}},
		{"lone_high_surrogate", []byte(`"\uD800"`)},
		{"lone_low_surrogate", []byte(`"\uDC00"`)},
		{"bad_surrogate_pair", []byte(`"\uD800\u0041"`)},
		{"unescaped_control", []byte("\"a\x00b\"")},
		{"leading_zero_number", []byte(`01`)},
		{"overflow_number", []byte(`1e999`)},
	}
	for _, tc := range malformed {
		t.Run(tc.name, func(t *testing.T) {
			if err := RejectDuplicateKeys(tc.raw); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestCanonicalizeJSONRFC8785Vectors(t *testing.T) {
	// RFC 8785 §3.2.3 sorting vector: UTF-16 code-unit order puts U+1F600 (D83D DE00) BEFORE U+FB33.
	in := `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`
	want := `{"\r":"Carriage Return","1":"One","` + "\u0080" + `":"Control","` + "\u00f6" + `":"Latin Small Letter O With Diaeresis","` + "\u20ac" + `":"Euro Sign","` + "\U0001f600" + `":"Emoji: Grinning Face","` + "\ufb33" + `":"Hebrew Letter Dalet With Dagesh"}`

	got, err := CanonicalizeJSON([]byte(in))
	if err != nil {
		t.Fatalf("CanonicalizeJSON sorting vector: %v", err)
	}
	if string(got) != want {
		t.Fatalf("RFC 8785 sorting mismatch:\ngot:  %q\nwant: %q", string(got), want)
	}

	// RFC 8785 §3.2.2.3 ES2019 number formatting vectors.
	numCases := []struct {
		in   string
		want string
	}{
		{`333333333.33333329`, `333333333.3333333`},
		{`1E30`, `1e+30`},
		{`4.50`, `4.5`},
		{`2e-3`, `0.002`},
		{`0.000000000000000000000000001`, `1e-27`},
		{`-0.0`, `0`},
		{`-0`, `0`},
		{`1e20`, `100000000000000000000`},
		{`1e21`, `1e+21`},
		{`1e-6`, `0.000001`},
		{`1e-7`, `1e-7`},
		{`123.4500`, `123.45`},
		{`1.0`, `1`},
		{`0e999`, `0`},
	}
	for _, tc := range numCases {
		got, err := CanonicalizeJSON([]byte(tc.in))
		if err != nil {
			t.Fatalf("CanonicalizeJSON(%s): %v", tc.in, err)
		}
		if string(got) != tc.want {
			t.Errorf("number %s: got %s, want %s", tc.in, string(got), tc.want)
		}
	}

	// Minimal escaping: <, >, &, U+2028, U+2029 remain unescaped; control chars use lowercase \u00xx.
	escIn := `{"s":"\u003c\u003e\u0026\b\f\n\r\t\u0007\u2028\u2029\"\\\/"}`
	escWant := "{\"s\":\"<>&\\b\\f\\n\\r\\t\\u0007\u2028\u2029\\\"\\\\/\"}"
	escGot, err := CanonicalizeJSON([]byte(escIn))
	if err != nil {
		t.Fatalf("CanonicalizeJSON escaping: %v", err)
	}
	if string(escGot) != escWant {
		t.Fatalf("escaping mismatch:\ngot:  %q\nwant: %q", string(escGot), escWant)
	}

	// Duplicate key must be rejected before canonicalizing.
	_, err = CanonicalizeJSON([]byte(`{"z":1,"a":2,"z":3}`))
	assertReasonCode(t, err, oath.ReasonDuplicateJSONKey)
}

func TestDecodeStrictJSONAndSHA256Canonical(t *testing.T) {
	type sample struct {
		A int          `json:"a"`
		B oath.Counter `json:"b"`
	}
	var dst sample
	if err := DecodeStrictJSON([]byte(`{"a":1,"b":"18446744073709551615"}`), &dst); err != nil {
		t.Fatalf("DecodeStrictJSON valid: %v", err)
	}
	if dst.A != 1 || dst.B != oath.Counter(^uint64(0)) {
		t.Fatalf("unexpected decoded struct: %+v", dst)
	}

	// Unknown field rejected.
	if err := DecodeStrictJSON([]byte(`{"a":1,"b":"2","extra":true}`), &dst); err == nil {
		t.Fatal("expected error for unknown field")
	}
	// Duplicate key rejected.
	err := DecodeStrictJSON([]byte(`{"a":1,"a":2,"b":"3"}`), &dst)
	assertReasonCode(t, err, oath.ReasonDuplicateJSONKey)

	svc := NewService()
	h1, err := svc.SHA256Canonical(json.RawMessage(`{ "b": 2, "a": 1 }`))
	if err != nil {
		t.Fatalf("SHA256Canonical h1: %v", err)
	}
	h2, err := svc.SHA256Canonical(map[string]int{"a": 1, "b": 2})
	if err != nil {
		t.Fatalf("SHA256Canonical h2: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("canonical hashes differ: %s vs %s", h1, h2)
	}
	if _, err := svc.SHA256Canonical(json.RawMessage(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("expected duplicate-key error in SHA256Canonical")
	}

	// Ensure CanonicalizeJSON handles embedded HTML chars produced by json.Marshal.
	h3, err := svc.SHA256Canonical(map[string]string{"x": "a<b&c>d"})
	if err != nil {
		t.Fatalf("SHA256Canonical h3: %v", err)
	}
	canon, err := svc.CanonicalizeJSON([]byte(`{"x":"a<b&c>d"}`))
	if err != nil {
		t.Fatalf("CanonicalizeJSON raw: %v", err)
	}
	if !bytes.Equal(canon, []byte(`{"x":"a<b&c>d"}`)) {
		t.Fatalf("unexpected canon: %s", string(canon))
	}
	if len(h3) != 64 {
		t.Fatalf("expected 64-hex hash, got %q", h3)
	}
}
