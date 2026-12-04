package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/exitcode"
)

func execute(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = Execute(context.Background(), args, strings.NewReader(""), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestVersionJSON(t *testing.T) {
	code, out, errOut := execute("version", "-o", "json")
	if code != exitcode.Pass || errOut != "" {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
	var env struct {
		Schema string `json:"schema"`
		Kind   string `json:"kind"`
		Items  []struct {
			Version string `json:"version"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if env.Schema != "nomothetes.io/cli/v1" || env.Kind != "Version" || len(env.Items) != 1 || env.Items[0].Version != "dev" {
		t.Fatalf("envelope = %+v", env)
	}
}

func TestVersionTable(t *testing.T) {
	code, out, _ := execute("version", "-o", "table")
	if code != 0 || !strings.HasPrefix(out, "nomo dev (commit unknown") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestUnknownCommandIsUsage(t *testing.T) {
	code, _, errOut := execute("frobnicate")
	if code != exitcode.Usage || !strings.Contains(errOut, "usage error") {
		t.Fatalf("code=%d stderr=%q", code, errOut)
	}
}

func TestBadOutputFlagIsUsage(t *testing.T) {
	code, out, errOut := execute("version", "-o", "yaml")
	if code != exitcode.Usage {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(out, `"kind":"Error"`) || !strings.Contains(errOut, "nomo: exit 2 (usage)") {
		t.Fatalf("stdout=%q stderr=%q", out, errOut)
	}
}

func TestStubCommandsExitWithEnvironment(t *testing.T) {
	for _, cmd := range []string{"lint", "verify", "check", "plan", "apply", "gitops", "status", "doctor",
		"explain", "wrap", "rollback", "diff", "uninstall", "init", "hook", "sanitize"} {
		code, out, _ := execute(cmd, "--any-flag", "-o", "json")
		if code != exitcode.Environment {
			t.Errorf("%s: code=%d, want %d", cmd, code, exitcode.Environment)
		}
		if !strings.Contains(out, "not implemented yet") {
			t.Errorf("%s: output lacks the not-implemented message: %s", cmd, out)
		}
	}
}
