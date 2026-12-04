package planfile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nomothetes/nomothetes/internal/canon"
	"github.com/nomothetes/nomothetes/internal/findings"
)

func samplePlan() *Plan {
	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return &Plan{
		Schema:     Schema,
		Context:    "kind-nomo",
		Server:     "https://127.0.0.1:6443",
		ClusterUID: "6f1c0000-0000-4000-8000-000000000001",
		User:       "alice",
		CreatedAt:  created,
		ExpiresAt:  created.Add(TTL),
		Objects: []Object{{
			GVK:       GVK{Group: "policy.nomothetes.io", Version: "v1alpha1", Kind: "ManagedPolicy"},
			Namespace: "shop",
			Name:      "api-ingress",
			Desired:   json.RawMessage(`{"apiVersion":"policy.nomothetes.io/v1alpha1","kind":"ManagedPolicy"}`),
			Diff:      []string{"spec.candidate"},
			Labels:    []string{"FirstPolicy"},
		}},
		Findings: []findings.Finding{findings.New(findings.CNP001, findings.Observed{Namespace: "shop", Name: "api-ingress"})},
		Consents: []findings.Consent{findings.ConsentUnshadowed},
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	b, err := Encode(samplePlan())
	if err != nil {
		t.Fatal(err)
	}
	p, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.Hash == "" || p.Objects[0].Name != "api-ingress" || p.Consents[0] != findings.ConsentUnshadowed {
		t.Fatalf("round trip = %+v", p)
	}
	want, err := p.ComputeHash()
	if err != nil {
		t.Fatal(err)
	}
	if p.Hash != want {
		t.Fatalf("Hash = %s, ComputeHash = %s", p.Hash, want)
	}
}

func TestHashIgnoresTheHashField(t *testing.T) {
	a := samplePlan()
	b := samplePlan()
	b.Hash = "sha256:something-else"
	ha, _ := a.ComputeHash()
	hb, _ := b.ComputeHash()
	if ha != hb {
		t.Fatal("ComputeHash must not depend on Hash")
	}
	b.User = "mallory"
	hb, _ = b.ComputeHash()
	if ha == hb {
		t.Fatal("ComputeHash must depend on the content")
	}
}

func TestDecodeRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"wrong schema":  `{"schema":"nomothetes.io/plan/v0"}`,
		"unknown field": `{"schema":"nomothetes.io/plan/v1","extra":1}`,
		"not json":      `plan`,
	} {
		if _, err := Decode([]byte(doc)); err == nil {
			t.Errorf("%s: Decode should fail", name)
		}
	}
}

func TestWriteAndRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plan.json")
	sum, err := Write(path, samplePlan())
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
	p, raw, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if canon.HexSHA256(raw) != sum || len(sum) != 64 {
		t.Fatalf("Write returned %s, file hashes to %s", sum, canon.HexSHA256(raw))
	}
	if p.Context != "kind-nomo" {
		t.Fatalf("Read = %+v", p)
	}
}

func TestReadRegularRefusesNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, make([]byte, MaxBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]string{"symlink": link, "fifo": fifo, "directory": dir, "too big": big, "missing": filepath.Join(dir, "nope")} {
		if _, err := ReadRegular(p); err == nil {
			t.Errorf("%s: ReadRegular should fail", name)
		}
	}
	if _, err := ReadRegular(target); err != nil {
		t.Fatalf("regular file: %v", err)
	}
}

func TestExpired(t *testing.T) {
	p := samplePlan()
	if p.Expired(p.CreatedAt.Add(59 * time.Minute)) {
		t.Fatal("not yet expired")
	}
	if !p.Expired(p.ExpiresAt) {
		t.Fatal("expired at ExpiresAt")
	}
}

func TestSpecHashCoversSpecAndAnnotationsOnly(t *testing.T) {
	obj := map[string]any{
		"metadata": map[string]any{"name": "a", "resourceVersion": "1", "annotations": map[string]any{"x": "1"}},
		"spec":     map[string]any{"suspend": false},
		"status":   map[string]any{"observedGeneration": 1},
	}
	h1, err := SpecHash(obj)
	if err != nil {
		t.Fatal(err)
	}
	obj["metadata"].(map[string]any)["resourceVersion"] = "2"
	obj["status"] = map[string]any{"observedGeneration": 2}
	h2, _ := SpecHash(obj)
	if h1 != h2 {
		t.Fatal("SpecHash must ignore resourceVersion and status")
	}
	obj["metadata"].(map[string]any)["annotations"] = map[string]any{"x": "2"}
	h3, _ := SpecHash(obj)
	if h3 == h1 || !strings.HasPrefix(h3, "sha256:") {
		t.Fatal("SpecHash must cover annotations")
	}
}

// A standard JSON tool, or a reviewer reading the file, must see the same
// plan Decode returns: no key that matches a field only when case is
// ignored, no duplicate key whose last value silently wins, and no second
// value after the plan.
func TestDecodeRejectsAmbiguousJSON(t *testing.T) {
	b, err := Encode(samplePlan())
	if err != nil {
		t.Fatal(err)
	}
	good := string(b)
	if _, err := Decode([]byte(good + " \n")); err != nil {
		t.Fatalf("trailing whitespace: %v", err)
	}
	edit := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("encoded plan has no %q", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for name, doc := range map[string]string{
		"case-folded key":            edit(`"user": "alice"`, `"USER": "mallory"`),
		"duplicate key":              edit(`"user": "alice"`, `"user": "alice", "user": "mallory"`),
		"case-folded nested key":     edit(`"desired": `, `"Desired": {"evil": 1}, "desired": `),
		"duplicate nested key":       edit(`"desired": `, `"desired": {"evil": 1}, "desired": `),
		"trailing object":            good + `{"x":1}`,
		"trailing closing brace":     good + `}`,
		"trailing closing bracket":   good + `]`,
		"trailing non-JSON":          good + `x`,
		"case-folded key in finding": edit(`"consented": false`, `"Consented": true`),
	} {
		if _, err := Decode([]byte(doc)); err == nil {
			t.Errorf("%s: Decode should fail", name)
		}
	}
}
