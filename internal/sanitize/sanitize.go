// Package sanitize removes characters that can hide or forge text from strings
// that nomo did not compute: C0 and C1 controls, ANSI escape sequences, bidi
// controls, zero-width and other invisible characters, Unicode Tag characters
// and variation selectors. Invalid UTF-8 becomes U+FFFD.
//
// This is the M0 subset of design §9 layer 3. M1 adds grammar checks, escaping
// of non-ASCII, length caps and redaction.
package sanitize

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Counts reports what a call changed. It is the envelope's `sanitized` object.
type Counts struct {
	NonprintableRemoved int `json:"nonprintableRemoved"`
	InvalidReplaced     int `json:"invalidReplaced"`
}

// Add adds o to c.
func (c *Counts) Add(o Counts) {
	c.NonprintableRemoved += o.NonprintableRemoved
	c.InvalidReplaced += o.InvalidReplaced
}

// Zero reports whether nothing was changed.
func (c Counts) Zero() bool { return c == Counts{} }

// String sanitizes one field value. It removes every C0 control, including
// newline and tab.
func String(s string) (string, Counts) { return clean(s, false) }

// Text sanitizes multi-line text, such as a rendered table. It keeps newline
// and tab and removes everything String removes.
func Text(s string) (string, Counts) { return clean(s, true) }

const (
	esc = 0x1b
	bel = 0x07
)

func clean(s string, keepWhitespace bool) (string, Counts) {
	var b strings.Builder
	b.Grow(len(s))
	var c Counts
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			b.WriteRune(utf8.RuneError)
			c.InvalidReplaced++
			i++
			continue
		}
		if n := escapeLen(s[i:]); n > 0 {
			c.NonprintableRemoved += utf8.RuneCountInString(s[i : i+n])
			i += n
			continue
		}
		if keepWhitespace && (r == '\n' || r == '\t') {
			b.WriteRune(r)
		} else if remove(r) {
			c.NonprintableRemoved++
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String(), c
}

// escapeLen returns the byte length of an ANSI escape sequence at the start of
// s, or 0 when s does not start with one.
func escapeLen(s string) int {
	if s == "" {
		return 0
	}
	if s[0] == esc {
		if len(s) == 1 {
			return 1
		}
		switch s[1] {
		case '[':
			return 2 + csiLen(s[2:])
		case ']', 'P', 'X', '^', '_':
			return 2 + stringLen(s[2:])
		}
		if s[1] >= 0x20 && s[1] <= 0x7e {
			return 2
		}
		return 1
	}
	r, size := utf8.DecodeRuneInString(s)
	switch r {
	case 0x9b: // C1 CSI
		return size + csiLen(s[size:])
	case 0x9d, 0x90, 0x98, 0x9e, 0x9f: // C1 OSC, DCS, SOS, PM, APC
		return size + stringLen(s[size:])
	}
	return 0
}

// csiLen consumes CSI parameter (0x30-0x3f) and intermediate (0x20-0x2f)
// bytes and one final byte (0x40-0x7e).
func csiLen(s string) int {
	i := 0
	for i < len(s) && s[i] >= 0x30 && s[i] <= 0x3f {
		i++
	}
	for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
		i++
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
		i++
	}
	return i
}

// stringLen consumes a control string up to and including its terminator:
// BEL, ESC \ or C1 ST (U+009C). It also stops before a newline, which it does
// not consume, so one untrusted line in Text cannot hide the lines after it.
// An unterminated string with no newline runs to the end.
func stringLen(s string) int {
	for i := 0; i < len(s); {
		switch {
		case s[i] == '\n':
			return i
		case s[i] == bel:
			return i + 1
		case s[i] == esc && i+1 < len(s) && s[i+1] == '\\':
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c {
			return i + size
		}
		i += size
	}
	return len(s)
}

func remove(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f, r >= 0x80 && r <= 0x9f: // C0, DEL, C1
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069: // bidi
		return true
	case r == 0x00ad, r == 0x034f, r == 0x180e, r >= 0x200b && r <= 0x200d, r >= 0x2060 && r <= 0x2064, r == 0xfeff: // invisible
		return true
	case r >= 0xe0000 && r <= 0xe007f: // Tag characters
		return true
	case r >= 0xfe00 && r <= 0xfe0f, r >= 0xe0100 && r <= 0xe01ef: // variation selectors
		return true
	}
	return false
}

// JSON re-encodes one JSON value with every string, keys included, passed
// through String. Field order and numbers are kept exactly. HTML characters are
// not escaped.
func JSON(in []byte) ([]byte, Counts, error) {
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	var out bytes.Buffer
	var total Counts

	type frame struct {
		object    bool
		n         int
		wantValue bool // in an object: a key was written, its value comes next
	}
	var stack []frame
	started := false

	writeString := func(s string) error {
		clean, c := String(s)
		total.Add(c)
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(clean); err != nil {
			return err
		}
		out.Truncate(out.Len() - 1) // Encode appends a newline
		return nil
	}
	// beforeValue writes the separator a value needs and records it.
	beforeValue := func() {
		if len(stack) == 0 {
			return
		}
		top := &stack[len(stack)-1]
		if top.object {
			top.wantValue = false
			top.n++
			return
		}
		if top.n > 0 {
			out.WriteByte(',')
		}
		top.n++
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, Counts{}, err
		}
		if len(stack) == 0 && started {
			return nil, Counts{}, errors.New("sanitize: trailing data after JSON value")
		}
		started = true
		if len(stack) > 0 {
			top := &stack[len(stack)-1]
			if top.object && !top.wantValue {
				if d, ok := tok.(json.Delim); ok && d == '}' {
					out.WriteByte('}')
					stack = stack[:len(stack)-1]
					continue
				}
				key, ok := tok.(string)
				if !ok {
					return nil, Counts{}, errors.New("sanitize: object key is not a string")
				}
				if top.n > 0 {
					out.WriteByte(',')
				}
				if err := writeString(key); err != nil {
					return nil, Counts{}, err
				}
				out.WriteByte(':')
				top.wantValue = true
				continue
			}
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				beforeValue()
				out.WriteByte(byte(v))
				stack = append(stack, frame{object: v == '{'})
			case ']':
				out.WriteByte(']')
				stack = stack[:len(stack)-1]
			default:
				return nil, Counts{}, errors.New("sanitize: unexpected delimiter")
			}
		case string:
			beforeValue()
			if err := writeString(v); err != nil {
				return nil, Counts{}, err
			}
		case json.Number:
			beforeValue()
			out.WriteString(v.String())
		case bool:
			beforeValue()
			if v {
				out.WriteString("true")
			} else {
				out.WriteString("false")
			}
		case nil:
			beforeValue()
			out.WriteString("null")
		}
	}
	if !started || len(stack) != 0 {
		return nil, Counts{}, errors.New("sanitize: incomplete JSON value")
	}
	return out.Bytes(), total, nil
}
