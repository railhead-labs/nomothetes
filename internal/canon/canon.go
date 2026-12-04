// Package canon produces canonical JSON and the sha256 hashes every content,
// spec and plan hash in Nomothetes is built from.
//
// Canonical JSON: object keys sorted, no insignificant whitespace, no HTML
// escaping, and integral numbers written as integers whatever their Go type
// (YAML decoding gives float64, the API server gives int64).
package canon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
)

// JSON returns the canonical JSON encoding of v.
func JSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(normalise(generic)); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SHA256 returns "sha256:<hex>" of JSON(v).
func SHA256(v any) (string, error) {
	b, err := JSON(v)
	if err != nil {
		return "", err
	}
	return Ref(b), nil
}

// HexSHA256 returns the lowercase hex sha256 of b. `--expect-sha256` and the
// plan-hash annotation use this form.
func HexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Ref returns "sha256:" + HexSHA256(b).
func Ref(b []byte) string { return "sha256:" + HexSHA256(b) }

const maxExactInt = 1 << 53

func normalise(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = normalise(e)
		}
		return t
	case []any:
		for i, e := range t {
			t[i] = normalise(e)
		}
		return t
	case json.Number:
		if _, err := strconv.ParseInt(t.String(), 10, 64); err == nil {
			return t
		}
		f, err := strconv.ParseFloat(t.String(), 64)
		if err == nil && f == math.Trunc(f) && math.Abs(f) < maxExactInt {
			return json.Number(strconv.FormatInt(int64(f), 10))
		}
		return t
	}
	return v
}
