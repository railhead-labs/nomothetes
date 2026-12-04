package envelope

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/nomothetes/nomothetes/internal/findings"
)

func TestNewEnvelopeGolden(t *testing.T) {
	e := New("LintResult", Static, DataPathOffline)
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":"nomothetes.io/cli/v1","kind":"LintResult","evidence":"static","dataPath":"offline",` +
		`"complete":true,"truncated":false,"omitted":0,"capabilities":{},"items":[],"reviewRequired":[],` +
		`"findings":[],"exitCode":0,"observed":{"serverMessages":[]},"sanitized":{"nonprintableRemoved":0,"invalidReplaced":0}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

func TestContextIsOmittedWhenEmpty(t *testing.T) {
	e := New("StatusResult", Reported, DataPathAPIServer)
	e.Context = "kind-nomo"
	b, _ := json.Marshal(e)
	if !strings.Contains(string(b), `"context":"kind-nomo"`) {
		t.Fatalf("context missing: %s", b)
	}
}

func TestAddServerMessageCapsLengthAndCount(t *testing.T) {
	e := New("X", Static, DataPathOffline)
	e.AddServerMessage(strings.Repeat("\U000020AC", 300)) // 900 bytes; byte 512 is inside a 3-byte rune
	if got := e.Observed.ServerMessages[0]; len(got) > MaxServerMessageBytes || !utf8.ValidString(got) {
		t.Fatalf("message not capped on a rune boundary: %d bytes", len(got))
	}
	for i := 0; i < MaxServerMessages+10; i++ {
		e.AddServerMessage("w")
	}
	if len(e.Observed.ServerMessages) != MaxServerMessages {
		t.Fatalf("messages = %d, want %d", len(e.Observed.ServerMessages), MaxServerMessages)
	}
}

func TestExitFromFindings(t *testing.T) {
	e := New("PlanResult", Static, DataPathAPIServer)
	e.Findings = []findings.Finding{findings.New(findings.CNP004, findings.Observed{}), findings.New(findings.CNP002, findings.Observed{})}
	e.SetExitFromFindings(findings.FailOnBlocking)
	if e.ExitCode != 1 {
		t.Fatalf("ExitCode = %d, want 1", e.ExitCode)
	}
	if e.Findings[0].Code != findings.CNP002 {
		t.Fatal("SetExitFromFindings must sort findings, blocking first")
	}
}

func TestEvidenceLabels(t *testing.T) {
	for _, l := range []EvidenceLabel{Measured, Estimate, Static, Reported} {
		if !l.Valid() {
			t.Errorf("%q must be valid", l)
		}
	}
	if EvidenceLabel("guess").Valid() {
		t.Error("unknown label must be invalid")
	}
}
