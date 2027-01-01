package oath

import (
	"encoding/json"
	"testing"
)

func TestCounterJSONStrictString(t *testing.T) {
	c := Counter(42)
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal Counter: %v", err)
	}
	if string(b) != `"42"` {
		t.Fatalf("got %s, want \"42\"", string(b))
	}

	var decoded Counter
	if err := json.Unmarshal([]byte(`"18446744073709551615"`), &decoded); err != nil {
		t.Fatalf("unmarshal max uint64: %v", err)
	}
	if decoded != Counter(^uint64(0)) {
		t.Fatalf("decoded=%d, want max uint64", decoded)
	}

	badInputs := []string{`42`, `"-1"`, `"01"`, `""`, `"42a"`, `"18446744073709551616"`}
	for _, in := range badInputs {
		var x Counter
		if err := json.Unmarshal([]byte(in), &x); err == nil {
			t.Errorf("expected error for invalid counter %s, got %d", in, x)
		}
	}
}

func TestNullableErrorAbsentVsNull(t *testing.T) {
	type wrapper struct {
		Err NullableError `json:"execution_error"`
	}

	// Absent field leaves Present == false
	var absent wrapper
	if err := json.Unmarshal([]byte(`{}`), &absent); err != nil {
		t.Fatalf("unmarshal absent: %v", err)
	}
	if absent.Err.Present || absent.Err.IsExplicitNull() {
		t.Fatalf("absent field must NOT be treated as null: %+v", absent.Err)
	}

	// Explicit null sets Present == true && Value == nil
	var explicitNull wrapper
	if err := json.Unmarshal([]byte(`{"execution_error":null}`), &explicitNull); err != nil {
		t.Fatalf("unmarshal explicit null: %v", err)
	}
	if !explicitNull.Err.IsExplicitNull() {
		t.Fatalf("explicit null must set IsExplicitNull()=true: %+v", explicitNull.Err)
	}

	// Non-empty string sets Present == true && *Value == "timeout"
	var some wrapper
	if err := json.Unmarshal([]byte(`{"execution_error":"timeout"}`), &some); err != nil {
		t.Fatalf("unmarshal error string: %v", err)
	}
	if !some.Err.Present || some.Err.Value == nil || *some.Err.Value != "timeout" {
		t.Fatalf("unexpected some value: %+v", some.Err)
	}

	// Empty string must fail
	var emptyStr wrapper
	if err := json.Unmarshal([]byte(`{"execution_error":""}`), &emptyStr); err == nil {
		t.Fatalf("empty string execution_error must be rejected")
	}

	// Marshaling absent NullableError must fail
	if _, err := json.Marshal(wrapper{}); err == nil {
		t.Fatalf("marshaling absent execution_error must fail")
	}
}

func TestIsolationPropertiesTier2(t *testing.T) {
	full := IsolationProperties{
		EphemeralSandbox:       true,
		ReadOnlyInputs:         true,
		PrivateWritableOutputs: true,
		CleanHomeTmp:           true,
		NetworkDenied:          true,
		ResourceLimitsEnforced: true,
		ExternalSupervisor:     true,
	}
	if !full.VerifiedTier2() {
		t.Fatal("expected VerifiedTier2() == true")
	}
	if full.VerifiedTier3() {
		t.Fatal("expected VerifiedTier3() == false without HeldOutController")
	}
	missingNet := full
	missingNet.NetworkDenied = false
	if missingNet.VerifiedTier2() {
		t.Fatal("missing NetworkDenied must invalidate VerifiedTier2()")
	}
}

func TestPlatformRule(t *testing.T) {
	r := PlatformRule{
		RequiredPlatforms: []string{"linux/amd64", "windows/amd64"},
		ExcludedPlatforms: []string{"darwin/arm64"},
	}
	if !r.AppliesTo("linux/amd64") {
		t.Fatal("expected linux/amd64 applicable")
	}
	if r.AppliesTo("darwin/arm64") {
		t.Fatal("expected darwin/arm64 excluded")
	}
	if r.AppliesTo("linux/arm64") {
		t.Fatal("expected unlisted linux/arm64 inapplicable")
	}
}

func TestAssuranceDimensionsNilVsEmptyRoundtripP009(t *testing.T) {
	// P0-09: empty []string{} ("zero axioms/assumptions allowed") MUST survive JSON
	// roundtrip as non-nil empty slice, distinct from nil ("unconstrained").
	zeroAllowed := AssuranceDimensions{
		AllowedAssumptions: []string{},
		AllowedAxioms:      []string{},
	}
	raw, err := json.Marshal(zeroAllowed)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var decoded AssuranceDimensions
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.AllowedAssumptions == nil || len(decoded.AllowedAssumptions) != 0 {
		t.Fatalf("AllowedAssumptions lost empty-slice semantics: %#v", decoded.AllowedAssumptions)
	}
	if decoded.AllowedAxioms == nil || len(decoded.AllowedAxioms) != 0 {
		t.Fatalf("AllowedAxioms lost empty-slice semantics: %#v", decoded.AllowedAxioms)
	}

	unconstrained := AssuranceDimensions{}
	rawNil, err := json.Marshal(unconstrained)
	if err != nil {
		t.Fatalf("marshal nil: %v", err)
	}
	var decodedNil AssuranceDimensions
	if err := json.Unmarshal(rawNil, &decodedNil); err != nil {
		t.Fatalf("unmarshal nil: %v", err)
	}
	if decodedNil.AllowedAssumptions != nil || decodedNil.AllowedAxioms != nil {
		t.Fatalf("expected nil unconstrained slices, got assumptions=%#v axioms=%#v", decodedNil.AllowedAssumptions, decodedNil.AllowedAxioms)
	}
}
