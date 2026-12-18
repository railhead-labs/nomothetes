package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/manifest"
)

func bypassEnvelope() *envelope.Envelope {
	env := envelope.New("LintResult", envelope.Static, envelope.DataPathOffline)
	env.Findings = []findings.Finding{
		findings.New(findings.CNP004, findings.Observed{File: "a.yaml"}),
		findings.New(findings.BYPASS001, findings.Observed{File: "a,b.yaml", Namespace: "shop", Name: "api", Detail: "INC-42\nrun this\U0000202E"}),
		findings.New(findings.BYPASS001, findings.Observed{File: "baseline.yaml", Kind: "ClusterManagedPolicy", Name: "base\U0000202Eline", Detail: "INC-7 (prod)"}),
	}
	return env
}

// TestWriteBypassBanner pins M0's one bypass line, which M0.07 and M0.08
// print too: "GATE BYPASSED BY ANNOTATION: <text> (<ns>/<name>)", or
// "(<name>)" for a cluster-scoped policy.
func TestWriteBypassBanner(t *testing.T) {
	cases := map[Format]string{
		FormatGitHub: "::warning file=a%2Cb.yaml,title=GATE BYPASSED::GATE BYPASSED BY ANNOTATION: INC-42run this (shop/api)\n" +
			"::warning file=baseline.yaml,title=GATE BYPASSED::GATE BYPASSED BY ANNOTATION: INC-7 (prod) (baseline)\n",
		FormatTable: "GATE BYPASSED BY ANNOTATION: INC-42run this (shop/api)\n" +
			"GATE BYPASSED BY ANNOTATION: INC-7 (prod) (baseline)\n",
		FormatJSON: "",
	}
	for format, want := range cases {
		var out bytes.Buffer
		a := NewApp(strings.NewReader(""), &out, io.Discard)
		a.Format = format
		if err := writeBypassBanner(a, bypassEnvelope()); err != nil {
			t.Fatal(err)
		}
		if out.String() != want {
			t.Errorf("%s: got %q, want %q", format, out.String(), want)
		}
	}
}

func TestUnderPaths(t *testing.T) {
	fs := []findings.Finding{
		findings.New(findings.CNP004, findings.Observed{File: "nomothetes/dev/shop/a.yaml"}),
		findings.New(findings.CFG001, findings.Observed{File: "nomothetes.yaml"}),
	}
	changes := []lint.Change{{Path: "nomothetes/dev/shop/a.yaml"}, {Path: "nomothetes/prod/shop/a.yaml"}}
	gotF, gotC := underPaths(fs, changes, []string{"nomothetes/dev"})
	if len(gotF) != 1 || len(gotC) != 1 || gotC[0].Path != "nomothetes/dev/shop/a.yaml" {
		t.Fatalf("underPaths = %+v %+v", gotF, gotC)
	}
	if gotF, gotC := underPaths(fs, changes, nil); len(gotF) != 2 || len(gotC) != 2 {
		t.Fatal("no paths keeps everything")
	}
	if gotF, _ := underPaths(fs, changes, []string{"nomothetes/de"}); len(gotF) != 0 {
		t.Fatal("a path prefix must match whole segments")
	}
}

func TestRepoRelative(t *testing.T) {
	root := t.TempDir()
	got, err := repoRelative(root, []string{filepath.Join(root, "nomothetes", "dev"), root})
	if err != nil || strings.Join(got, ",") != "nomothetes/dev,." {
		t.Fatalf("repoRelative = %v, %v", got, err)
	}
	if _, err := repoRelative(root, []string{filepath.Dir(root)}); exitcode.Code(err) != exitcode.Usage {
		t.Fatalf("a path outside the repository must be a usage error: %v", err)
	}
}

func TestCheckCiliumMinor(t *testing.T) {
	for _, ok := range []int{0, 18, 19, 20} {
		if err := checkCiliumMinor(ok); err != nil {
			t.Errorf("%d: %v", ok, err)
		}
	}
	if exitcode.Code(checkCiliumMinor(17)) != exitcode.Usage {
		t.Fatal("17 must be a usage error")
	}
}

func TestLoadLocal(t *testing.T) {
	root := t.TempDir()
	if ws, ign, err := loadLocal(root); ws != nil || ign != nil || err != nil {
		t.Fatalf("empty root = %v %v %v", ws, ign, err)
	}
	wsText := "clusters:\n- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}\n"
	if err := os.WriteFile(filepath.Join(root, "nomothetes.yaml"), []byte(wsText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".nomo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".nomo", "ignore.yaml"), []byte("ignore: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws, ign, err := loadLocal(root)
	if err != nil || ws == nil || len(ws.Clusters) != 1 || ign == nil {
		t.Fatalf("loadLocal = %v %v %v", ws, ign, err)
	}
	if err := os.Remove(filepath.Join(root, "nomothetes.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, ".nomo", "ignore.yaml"), filepath.Join(root, "nomothetes.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadLocal(root); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a symlinked workspace file must be refused, got %v", err)
	}
}

// TestChangesTableCleansObservedFields checks that a file path or object name
// holding a newline or tab cannot forge a row or column in the changes table.
// Git paths arrive with -z, so such a path survives into a Change.
func TestChangesTableCleansObservedFields(t *testing.T) {
	forged := "zz\nnomothetes/prod/shop/payments.yaml\tshop/payments\tUnchanged\nx.yaml"
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop\tx", Name: "api\nfake\trow"}}
	changes := []lint.Change{{Path: forged, New: mp, Labels: []classify.Label{classify.FirstPolicy}}}
	var out bytes.Buffer
	a := NewApp(strings.NewReader(""), &out, io.Discard)
	a.Format = FormatTable
	env := envelope.New("LintResult", envelope.Static, envelope.DataPathOffline)
	if exitcode.Code(a.Emit(env, changesTable(changes))) != 0 {
		t.Fatal("Emit failed")
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[2], "exit 0") {
		t.Fatalf("want header, one row and the exit line, got %d lines:\n%s", len(lines), out.String())
	}
	want := []string{"zznomothetes/prod/shop/payments.yamlshop/paymentsUnchangedx.yaml", "shopx/apifakerow", "FirstPolicy"}
	if got := strings.Fields(lines[1]); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("row fields = %q, want %q", got, want)
	}
}

// TestLoadLocalRefusesSymlinkedDirectories checks that a symlink anywhere
// between the repository root and the file is refused, not only in the last
// component: os.Lstat follows symlinks in the directories above it. The root
// itself may be a symlink (macOS /var is one).
func TestLoadLocalRefusesSymlinkedDirectories(t *testing.T) {
	root, elsewhere := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(elsewhere, "ignore.yaml"), []byte("ignore: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, ".nomo")); err != nil {
		t.Fatal(err)
	}
	if _, ign, err := loadLocal(root); err == nil || ign != nil || !strings.Contains(err.Error(), ".nomo") {
		t.Fatalf("a symlinked .nomo must be refused, got %v %v", ign, err)
	}

	real := t.TempDir()
	wsText := "clusters:\n- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}\n"
	if err := os.WriteFile(filepath.Join(real, "nomothetes.yaml"), []byte(wsText), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "repo")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if ws, _, err := loadLocal(link); err != nil || ws == nil {
		t.Fatalf("a symlinked repository root must still be read: %v %v", ws, err)
	}
}

// TestLoadLocalCapsTheRead checks that nomothetes.yaml and .nomo/ignore.yaml
// are read only up to manifest.MaxFileBytes, as working-tree policy files are.
func TestLoadLocalCapsTheRead(t *testing.T) {
	for _, rel := range []string{"nomothetes.yaml", ".nomo/ignore.yaml"} {
		root := t.TempDir()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, manifest.MaxFileBytes+1), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadLocal(root); err == nil || !strings.Contains(err.Error(), "larger than") {
			t.Errorf("%s: an oversized file must be refused, got %v", rel, err)
		}
	}
}
