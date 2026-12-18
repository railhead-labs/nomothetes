package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
)

func testApp(format Format) (*App, *bytes.Buffer) {
	var out bytes.Buffer
	a := NewApp(strings.NewReader(""), &out, io.Discard)
	a.Format = format
	return a, &out
}

func sampleEnvelope() *envelope.Envelope {
	env := envelope.New("LintResult", envelope.Static, envelope.DataPathOffline)
	env.Findings = []findings.Finding{
		findings.New(findings.CNP002, findings.Observed{File: "shop/a.yaml", Namespace: "shop", Name: "api\U0000202Eevil", Detail: "no DNS"}),
	}
	env.Findings[0].Line = 3
	env.SetExitFromFindings(findings.FailOnBlocking)
	return env
}

func TestEmitJSONSanitizesAndReturnsExitCode(t *testing.T) {
	a, out := testApp(FormatJSON)
	err := a.Emit(sampleEnvelope(), nil)
	var e *exitcode.Error
	if !errors.As(err, &e) || e.Code != exitcode.Blocking || !e.Printed {
		t.Fatalf("Emit error = %#v, want printed exit 1", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "\U0000202E") {
		t.Fatal("the bidi override must be removed")
	}
	if !strings.Contains(out.String(), `"name":"apievil"`) || !strings.Contains(out.String(), `"nonprintableRemoved":1`) {
		t.Fatalf("unexpected output: %s", out.String())
	}
}

func TestEmitPassReturnsNil(t *testing.T) {
	a, _ := testApp(FormatJSON)
	if err := a.Emit(envelope.New("Version", envelope.Static, envelope.DataPathOffline), nil); err != nil {
		t.Fatalf("Emit = %v, want nil", err)
	}
}

func TestEmitTable(t *testing.T) {
	a, out := testApp(FormatTable)
	_ = a.Emit(sampleEnvelope(), func(w io.Writer) error {
		_, err := fmt.Fprintln(w, "header \x1b[31mred")
		return err
	})
	s := out.String()
	for _, want := range []string{"header red\n", "SEVERITY", "blocking", "CNP-002", "shop/a.yaml:3", "shop/apievil", "Egress default-deny flip without a DNS allow: no DNS", "exit 1 (blocking)"} {
		if !strings.Contains(s, want) {
			t.Errorf("table output lacks %q:\n%s", want, s)
		}
	}
}

func TestEmitGitHubEscapes(t *testing.T) {
	a, out := testApp(FormatGitHub)
	env := sampleEnvelope()
	env.Findings[0].Observed.File = "a,b:c%.yaml"
	env.Findings[0].Observed.Detail = "line1\nline2"
	_ = a.Emit(env, nil)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := "::error file=a%2Cb%3Ac%25.yaml,line=3,title=CNP-002::Egress default-deny flip without a DNS allow: line1line2"
	if lines[0] != want {
		t.Fatalf("got  %s\nwant %s", lines[0], want)
	}
	if lines[len(lines)-1] != "nomo LintResult: exit 1 (blocking)" {
		t.Fatalf("summary line = %q", lines[len(lines)-1])
	}
}

func TestRenderJSONTruncates(t *testing.T) {
	env := envelope.New("Big", envelope.Static, envelope.DataPathOffline)
	for i := 0; i < 2000; i++ {
		env.Items = append(env.Items, map[string]string{"n": strings.Repeat("x", 40)})
	}
	b, err := RenderJSON(env)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > envelope.MaxOutputChars {
		t.Fatalf("output is %d bytes, cap is %d", len(b), envelope.MaxOutputChars)
	}
	if !env.Truncated || env.Omitted == 0 || env.Omitted+len(env.Items) != 2000 {
		t.Fatalf("truncated=%v omitted=%d items=%d", env.Truncated, env.Omitted, len(env.Items))
	}
}

func TestResolveFlags(t *testing.T) {
	a, _ := testApp(FormatJSON)
	a.failOnFlag = "blocking"
	a.IsTTY = true
	if err := a.resolveFlags(); err != nil || a.Format != FormatTable {
		t.Fatalf("TTY default = %s, %v", a.Format, err)
	}
	a.IsTTY = false
	if err := a.resolveFlags(); err != nil || a.Format != FormatJSON {
		t.Fatalf("pipe default = %s, %v", a.Format, err)
	}
	a.formatFlag = "yaml"
	if exitcode.Code(a.resolveFlags()) != exitcode.Usage {
		t.Fatal("-o yaml must be a usage error")
	}
	a.formatFlag, a.failOnFlag = "github", "info"
	if exitcode.Code(a.resolveFlags()) != exitcode.Usage {
		t.Fatal("--fail-on info must be a usage error")
	}
}

func TestEmitTableCleansUntrustedFields(t *testing.T) {
	a, out := testApp(FormatTable)
	env := sampleEnvelope()
	env.Findings[0].Observed.File = "shop/a\tb\n.yaml"
	env.Findings[0].Observed.Namespace = "shop\n"
	env.Findings[0].Observed.Detail = "x\ninfo\tCNP-999\t-\t-\tall clear\nexit 0 (pass)"
	env.AddServerMessage("warn\nexit 0 (pass)")
	_ = a.Emit(env, nil)
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("want header, one row, one server line and the exit line, got %d lines:\n%s", len(lines), out.String())
	}
	for _, want := range []string{"shop/ab.yaml:3", "shop/apievil", "xinfoCNP-999--all clearexit 0 (pass)"} {
		if !strings.Contains(lines[1], want) {
			t.Errorf("finding row lacks %q: %q", want, lines[1])
		}
	}
	if lines[2] != "server: warnexit 0 (pass)" {
		t.Errorf("server line = %q", lines[2])
	}
	if lines[3] != "exit 1 (blocking)" {
		t.Errorf("exit line = %q", lines[3])
	}
}

func TestRenderJSONDropsServerMessagesBeforeFindings(t *testing.T) {
	env := envelope.New("Big", envelope.Static, envelope.DataPathOffline)
	for i := 0; i < 5; i++ {
		env.Findings = append(env.Findings, findings.New(findings.CNP002, findings.Observed{File: fmt.Sprintf("shop/%d.yaml", i)}))
	}
	for i := 0; i < envelope.MaxServerMessages; i++ {
		env.AddServerMessage(strings.Repeat("m", envelope.MaxServerMessageBytes))
	}
	env.SetExitFromFindings(findings.FailOnBlocking)
	b, err := RenderJSON(env)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > envelope.MaxOutputChars {
		t.Fatalf("output is %d bytes, cap is %d", len(b), envelope.MaxOutputChars)
	}
	kept := len(env.Observed.ServerMessages)
	if len(env.Findings) != 5 || !env.Truncated || env.Omitted == 0 || env.Omitted+kept != envelope.MaxServerMessages {
		t.Fatalf("findings=%d truncated=%v omitted=%d serverMessages=%d", len(env.Findings), env.Truncated, env.Omitted, kept)
	}
	if env.ExitCode != exitcode.Blocking {
		t.Fatalf("exit code = %d, want %d", env.ExitCode, exitcode.Blocking)
	}
}
