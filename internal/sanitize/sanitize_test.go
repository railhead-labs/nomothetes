package sanitize

import (
	"encoding/json"
	"testing"
)

func TestString(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		removed int
		invalid int
	}{
		{"plain", "api-ingress", "api-ingress", 0, 0},
		{"unicode letters stay", "caf\U000000E9 \U00002615", "caf\U000000E9 \U00002615", 0, 0},
		{"C0 including newline and tab", "a\x00b\nc\td\re", "abcde", 4, 0},
		{"DEL", "a\x7fb", "ab", 1, 0},
		{"C1", "a\U00000085b\U0000009Cc", "abc", 2, 0},
		{"ANSI CSI colour", "\x1b[31mred\x1b[0m", "red", 9, 0},
		{"ANSI OSC title with BEL", "\x1b]0;pwned\x07ok", "ok", 10, 0},
		{"ANSI OSC with ST", "\x1b]8;;http://x\x1b\\link", "link", 15, 0},
		{"C1 CSI", "\U0000009B2Jclear", "clear", 3, 0},
		{"lone ESC", "a\x1b", "a", 1, 0},
		{"two-byte escape", "\x1bcreset", "reset", 2, 0},
		{"bidi override", "abc\U0000202Eevil\U0000202C", "abcevil", 2, 0},
		{"bidi isolates and marks", "\U00002066x\U00002069\U0000200E\U0000200F\U0000061C", "x", 5, 0},
		{"zero width", "a\U0000200Bb\U0000200Cc\U0000200Dd\U00002060e\U0000FEFFf", "abcdef", 5, 0},
		{"soft hyphen and CGJ", "a\U000000ADb\U0000034Fc", "abc", 2, 0},
		{"tag characters", "hi\U000E0049\U000E0067\U000E006E", "hi", 3, 0},
		{"variation selectors", "x\U0000FE0Fy\U000E0100", "xy", 2, 0},
		{"invalid UTF-8", "a\xffb", "a\U0000FFFDb", 0, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, n := String(c.in)
			if got != c.want {
				t.Errorf("String(%q) = %q, want %q", c.in, got, c.want)
			}
			if n.NonprintableRemoved != c.removed || n.InvalidReplaced != c.invalid {
				t.Errorf("counts = %+v, want removed=%d invalid=%d", n, c.removed, c.invalid)
			}
		})
	}
}

func TestTextKeepsNewlineAndTab(t *testing.T) {
	got, n := Text("a\tb\nc\r\x1b[1md")
	if got != "a\tb\ncd" {
		t.Fatalf("Text = %q", got)
	}
	if n.NonprintableRemoved != 5 {
		t.Fatalf("removed = %d, want 5", n.NonprintableRemoved)
	}
}

// An unterminated control string in one untrusted row must not hide the rows
// after it, and a terminator in a later row must not hide the rows between.
func TestControlStringStopsAtNewline(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		removed int
	}{
		{"ESC SOS unterminated", "a\x1bXb\nc\n", "a\nc\n", 3},
		{"ESC OSC closed by a later BEL", "a\x1b]x\nb\x07\n", "a\nb\n", 4},
		{"C1 DCS unterminated", "a\U00000090x\nc", "a\nc", 2},
		{"table row", "warning  W1  harmless\x1bX\nblocking  B1  real\nexit 1 (findings)\n", "warning  W1  harmless\nblocking  B1  real\nexit 1 (findings)\n", 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, n := Text(c.in)
			if got != c.want {
				t.Errorf("Text(%q) = %q, want %q", c.in, got, c.want)
			}
			if n.NonprintableRemoved != c.removed {
				t.Errorf("removed = %d, want %d", n.NonprintableRemoved, c.removed)
			}
		})
	}
	if got, _ := String("a\x1bXb\nc"); got != "ac" {
		t.Errorf("String = %q, want %q", got, "ac")
	}
}

func TestCountsAdd(t *testing.T) {
	c := Counts{NonprintableRemoved: 1, InvalidReplaced: 2}
	c.Add(Counts{NonprintableRemoved: 3, InvalidReplaced: 4})
	if c != (Counts{NonprintableRemoved: 4, InvalidReplaced: 6}) {
		t.Fatalf("Add = %+v", c)
	}
	if c.Zero() {
		t.Fatal("Zero must be false")
	}
}

func TestJSONSanitizesKeysAndValuesAndKeepsOrder(t *testing.T) {
	// The bidi and zero-width characters are raw; the ESC is a JSON \\u escape.
	in := []byte("{\"z\":\"a\U0000202Eb\",\"a\U0000200Bkey\":[1,\"x\\u001b[2Jy\",true,null,{\"n\":-1.5e3}],\"m\":{}}")
	out, n, err := JSON(in)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"z":"ab","akey":[1,"xy",true,null,{"n":-1.5e3}],"m":{}}`
	if string(out) != want {
		t.Fatalf("JSON = %s\nwant   %s", out, want)
	}
	if n.NonprintableRemoved != 6 {
		t.Fatalf("removed = %d, want 6", n.NonprintableRemoved)
	}
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
}

func TestJSONDoesNotEscapeHTML(t *testing.T) {
	out, _, err := JSON([]byte(`{"a":"<b>&"}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"a":"<b>&"}` {
		t.Fatalf("JSON = %s", out)
	}
}

func TestJSONRejectsInvalidInput(t *testing.T) {
	for _, bad := range []string{``, `{`, `{"a":1}{"b":2}`, `[1,]`} {
		if _, _, err := JSON([]byte(bad)); err == nil {
			t.Errorf("JSON(%q) should fail", bad)
		}
	}
}
