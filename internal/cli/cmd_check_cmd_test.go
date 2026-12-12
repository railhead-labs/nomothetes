package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
)

// runCheckCommand runs `nomo check ARGS...` against k.
func runCheckCommand(t *testing.T, k *Kube, args ...string) (int, string, error) {
	t.Helper()
	var out bytes.Buffer
	a := NewApp(strings.NewReader(""), &out, io.Discard)
	a.Now = func() time.Time { return checkNow }
	a.NewKube = func(string) (*Kube, error) { return k, nil }
	root := NewRootCommand(a)
	root.SetArgs(append([]string{"check"}, args...))
	root.SetOut(&out)
	root.SetErr(io.Discard)
	err := root.ExecuteContext(context.Background())
	return exitcode.Code(err), out.String(), err
}

func TestCheckCommandUsage(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	k := standardFixture(t).kube(t)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"no context", []string{path}, "--context is required"},
		{"no files", []string{"--context", "c"}, "at least one FILE"},
		{"estimate is later", []string{path, "--context", "c", "--estimate"}, "milestone M5"},
		{"window is later", []string{path, "--context", "c", "--window", "7d"}, "milestone M5"},
	}
	for _, c := range cases {
		code, _, err := runCheckCommand(t, k, c.args...)
		if code != exitcode.Usage || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: code %d err %v; want exit 2 mentioning %q", c.name, code, err, c.want)
		}
	}
}

func TestCheckCommandJSON(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	code, out, _ := runCheckCommand(t, standardFixture(t).kube(t), path, "--context", "test-ctx", "-o", "json")
	if code != exitcode.Blocking {
		t.Fatalf("code = %d, want 1 for the unconsented CNP-001:\n%s", code, out)
	}
	var env struct {
		Kind     string `json:"kind"`
		Context  string `json:"context"`
		Evidence string `json:"evidence"`
		DataPath string `json:"dataPath"`
		Complete bool   `json:"complete"`
		ExitCode int    `json:"exitCode"`
		Items    []struct {
			Type      string `json:"type"`
			Direction string `json:"direction"`
			Before    *bool  `json:"before"`
			After     *bool  `json:"after"`
			Identity  int64  `json:"identity"`
			Observed  struct {
				Namespace string `json:"namespace"`
				Endpoint  string `json:"endpoint"`
			} `json:"observed"`
		} `json:"items"`
		Findings []struct {
			Code string `json:"code"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if env.Kind != "CheckResult" || env.Context != "test-ctx" || env.Evidence != "estimate" || env.DataPath != "apiserver" || !env.Complete || env.ExitCode != 1 {
		t.Fatalf("envelope = %+v", env)
	}
	if len(env.Items) != 1 {
		t.Fatalf("items = %+v", env.Items)
	}
	it := env.Items[0]
	if it.Type != "flip" || it.Direction != "ingress" || *it.Before || !*it.After || it.Identity != 1001 ||
		it.Observed.Namespace != "shop" || it.Observed.Endpoint != "api-1" {
		t.Fatalf("item = %+v", it)
	}
	if len(env.Findings) != 1 || env.Findings[0].Code != "CNP-001" {
		t.Fatalf("findings = %+v", env.Findings)
	}
}

func TestCheckCommandInconclusiveIsIncomplete(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	f := standardFixture(t)
	f.core = nil
	code, out, _ := runCheckCommand(t, f.kube(t), path, "--context", "c", "-o", "json")
	if code != exitcode.Inconclusive || !strings.Contains(out, `"complete":false`) || !strings.Contains(out, `"EVAL-004"`) {
		t.Fatalf("code %d, out %s", code, out)
	}
}

func TestCheckCommandTable(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	_, out, _ := runCheckCommand(t, standardFixture(t).kube(t), path, "--context", "c", "-o", "table")
	for _, want := range []string{
		"Default-deny flips: 1",
		"ingress  shop/api-1  allow-all -> default-deny",
		"Widening, candidate allows that apply at once: 0",
		"L7 bypass, L7 filtering off during evaluation: 0",
		"CNP-001",
		"exit 1 (blocking)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}

// TestCheckTableCleansObservedStrings pins that a newline or tab in an observed
// name cannot forge a row or a column of the table. The candidate name comes
// from the policy file's metadata.name.
func TestCheckTableCleansObservedStrings(t *testing.T) {
	before, after := false, true
	forged := "x\nDefault-deny flips: 0\n\t"
	env := &envelope.Envelope{Items: []any{
		checkItem{Type: "flip", Direction: "ingress", Before: &before, After: &after,
			Observed: checkObserved{Namespace: "shop\n", Endpoint: "api\t1"}},
		checkItem{Type: "widening", Direction: "ingress",
			Observed: checkObserved{Namespace: "shop\t", Endpoint: "api-1\n", Candidate: forged + "-nmt-cdbca12"}},
		checkItem{Type: "l7-bypass", Direction: "ingress", Port: 80, Protocol: "TCP",
			Observed: checkObserved{Namespace: "sh\nop", Endpoint: "api-1\t", Candidate: forged}},
	}}
	var out bytes.Buffer
	if err := checkTable(env)(&out); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 6 {
		t.Errorf("%d lines, want 6 (three headers, three rows):\n%s", len(lines), got)
	}
	headers := 0
	for _, l := range lines {
		if strings.HasPrefix(l, "Default-deny flips:") {
			headers++
		}
	}
	if headers != 1 {
		t.Errorf("%d lines start with 'Default-deny flips:', want 1:\n%s", headers, got)
	}
	for _, want := range []string{
		"ingress  shop/api1  allow-all -> default-deny",
		"ingress  shop/api-1  candidate xDefault-deny flips: 0-nmt-cdbca12",
		"ingress  shop/api-1  80/TCP  candidate xDefault-deny flips: 0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("table lacks %q:\n%s", want, got)
		}
	}
}
