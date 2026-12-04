package canon

import (
	"encoding/json"
	"testing"
)

// encoding/json already writes integral float64 and int64 values the same
// way, so only numbers that reach normalise in fraction or exponent form
// (raw JSON, json.Number, custom MarshalJSON) exercise it.
func TestJSONNormalisesRawNumbers(t *testing.T) {
	got, err := JSON(json.RawMessage(`{"b":8.08e3,"a":[1.0,2.5]}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":[1,2.5],"b":8080}`; string(got) != want {
		t.Fatalf("JSON = %s, want %s", got, want)
	}

	fromNumber, err := JSON(map[string]any{"x": json.Number("8080.0")})
	if err != nil {
		t.Fatal(err)
	}
	fromInt, err := JSON(map[string]any{"x": int64(8080)})
	if err != nil {
		t.Fatal(err)
	}
	if string(fromNumber) != string(fromInt) {
		t.Fatalf("JSON(json.Number 8080.0) = %s, JSON(int64 8080) = %s", fromNumber, fromInt)
	}
}

// Integral values at or above 2^53 are not exact in float64, so they keep
// their original form instead of being converted through int64.
func TestJSONKeepsLargeRawNumbers(t *testing.T) {
	got, err := JSON(json.RawMessage(`{"x":1e300}`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"x":1e300}`; string(got) != want {
		t.Fatalf("JSON = %s, want %s", got, want)
	}
}
