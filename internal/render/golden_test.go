package render

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// update rewrites testdata/golden from the current output:
//
//	go test ./internal/render/ -run TestGolden -update
//
// Review every changed golden file line by line before you commit it.
var update = flag.Bool("update", false, "rewrite testdata/golden/*.yaml from the current output")

// goldenCase is one file in testdata/cases.
type goldenCase struct {
	// CiliumMinor is Options.CiliumMinor; 0 means unknown.
	CiliumMinor int `json:"ciliumMinor"`
	// Policy is a ManagedPolicy or ClusterManagedPolicy. Its metadata.uid
	// becomes the owner uid; leave it out for a CLI preview.
	Policy json.RawMessage `json:"policy"`
}

// goldenOutput is one file in testdata/golden.
type goldenOutput struct {
	Error    string        `json:"error,omitempty"`
	Changes  []Change      `json:"changes,omitempty"`
	Children []goldenChild `json:"children,omitempty"`
}

type goldenChild struct {
	Role         v1alpha1.ChildRole `json:"role"`
	RenderedHash string             `json:"renderedHash"`
	Object       map[string]any     `json:"object"`
}

// loadCase reads a case file and returns the owner policy and options.
func loadCase(t *testing.T, path string) (v1alpha1.PolicyObject, Options) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var c goldenCase
	if err := yaml.UnmarshalStrict(data, &c); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var tm metav1.TypeMeta
	if err := json.Unmarshal(c.Policy, &tm); err != nil {
		t.Fatalf("%s: policy: %v", path, err)
	}
	p := v1alpha1.NewPolicyObject(tm.Kind)
	if p == nil {
		t.Fatalf("%s: policy kind %q is not ManagedPolicy or ClusterManagedPolicy", path, tm.Kind)
	}
	dec := json.NewDecoder(bytes.NewReader(c.Policy))
	dec.DisallowUnknownFields()
	if err := dec.Decode(p); err != nil {
		t.Fatalf("%s: policy: %v", path, err)
	}
	return p, Options{CiliumMinor: c.CiliumMinor}
}

// renderCase renders a case: the children (and the probe, when there is a
// primary) or the error, plus the candidate changes, as YAML.
func renderCase(t *testing.T, path string) []byte {
	t.Helper()
	p, opts := loadCase(t, path)
	var out goldenOutput
	r, err := Render(OwnerOf(p), p.PolicySpec(), opts)
	if err != nil {
		out.Error = err.Error()
	} else {
		if out.Changes, err = CandidateChanges(OwnerOf(p), p.PolicySpec(), opts); err != nil {
			t.Fatalf("CandidateChanges after a successful Render: %v", err)
		}
		children := r.Children()
		if r.Primary != nil {
			probe, err := Probe(r.Primary)
			if err != nil {
				t.Fatalf("Probe: %v", err)
			}
			children = append(children, probe)
		}
		for _, c := range children {
			out.Children = append(out.Children, goldenChild{Role: c.Role, RenderedHash: c.RenderedHash, Object: c.Object.Object})
		}
	}
	b, err := yaml.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGolden(t *testing.T) {
	cases, err := filepath.Glob(filepath.Join("testdata", "cases", "*.yaml"))
	if err != nil || len(cases) == 0 {
		t.Fatalf("no cases in testdata/cases: %v", err)
	}
	for _, path := range cases {
		name := strings.TrimSuffix(filepath.Base(path), ".yaml")
		t.Run(name, func(t *testing.T) {
			got := renderCase(t, path)
			golden := filepath.Join("testdata", "golden", name+".yaml")
			if *update {
				if err := os.WriteFile(golden, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v\nCreate it from the plan, or run: go test ./internal/render/ -run TestGolden -update", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from %s\n%s", golden, lineDiff(string(want), string(got)))
			}
		})
	}
}

// Every golden file needs a case, so a renamed case cannot leave a stale golden.
func TestGoldenFilesHaveCases(t *testing.T) {
	goldens, err := filepath.Glob(filepath.Join("testdata", "golden", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range goldens {
		c := filepath.Join("testdata", "cases", filepath.Base(g))
		if _, err := os.Stat(c); err != nil {
			t.Errorf("%s has no case file %s", g, c)
		}
	}
}

// lineDiff prints the first differing lines of two texts, so a failure points
// at the change instead of dumping two whole files.
func lineDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	var b strings.Builder
	shown := 0
	for i := 0; i < len(w) || i < len(g); i++ {
		var wl, gl string
		if i < len(w) {
			wl = w[i]
		}
		if i < len(g) {
			gl = g[i]
		}
		if wl == gl {
			continue
		}
		fmt.Fprintf(&b, "line %d:\n  want: %s\n  got:  %s\n", i+1, wl, gl)
		if shown++; shown == 10 {
			b.WriteString("  ...\n")
			break
		}
	}
	return b.String()
}
