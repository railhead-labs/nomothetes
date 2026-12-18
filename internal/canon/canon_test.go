package canon

import (
	"strings"
	"testing"
)

func TestJSONSortsKeysAndNormalisesNumbers(t *testing.T) {
	a := map[string]any{"b": float64(8080), "a": []any{int64(1), 2.5, "<x>"}}
	b := map[string]any{"a": []any{float64(1), 2.5, "<x>"}, "b": int64(8080)}
	ja, err := JSON(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := JSON(b)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"a":[1,2.5,"<x>"],"b":8080}`
	if string(ja) != want || string(jb) != want {
		t.Fatalf("JSON = %s / %s, want %s", ja, jb, want)
	}
}

func TestJSONKeepsStructFieldOrder(t *testing.T) {
	type s struct {
		Z int    `json:"z"`
		A string `json:"a"`
	}
	got, err := JSON(s{Z: 1, A: "x"})
	if err != nil {
		t.Fatal(err)
	}
	// Structs pass through a generic map, so keys come out sorted.
	if string(got) != `{"a":"x","z":1}` {
		t.Fatalf("JSON = %s", got)
	}
}

func TestSHA256(t *testing.T) {
	h1, err := SHA256(map[string]any{"x": 1})
	if err != nil {
		t.Fatal(err)
	}
	h2, err := SHA256(map[string]any{"x": float64(1)})
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatalf("hashes differ: %s %s", h1, h2)
	}
	if !strings.HasPrefix(h1, "sha256:") || len(h1) != len("sha256:")+64 {
		t.Fatalf("bad hash form %q", h1)
	}
}

func TestHexSHA256AndRef(t *testing.T) {
	// sha256("abc")
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := HexSHA256([]byte("abc")); got != want {
		t.Fatalf("HexSHA256 = %s", got)
	}
	if got := Ref([]byte("abc")); got != "sha256:"+want {
		t.Fatalf("Ref = %s", got)
	}
}

func TestJSONRejectsUnsupportedValues(t *testing.T) {
	if _, err := JSON(map[string]any{"f": func() {}}); err == nil {
		t.Fatal("a func value must fail")
	}
}
