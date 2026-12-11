package lint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

const layoutWS = `
clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
`

func TestLayout(t *testing.T) {
	ws, err := workspace.Parse([]byte(layoutWS))
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Workspace: ws}
	good := "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"
	if fs := lintText(t, good, mpYAML("api", "shop", okSpec), opts); len(fs) != 0 {
		t.Fatalf("matching path: %v", fs)
	}
	cases := map[string]string{
		"nomothetes/dev-us/other/ciliumnetworkpolicy-api.yaml":           "does not match the path namespace",
		"nomothetes/dev-us/shop/ciliumnetworkpolicy-web.yaml":            "does not match the path name",
		"nomothetes/dev-us/shop/ciliumclusterwidenetworkpolicy-api.yaml": "does not match the path kind",
		"nomothetes/prod-eu/shop/ciliumnetworkpolicy-api.yaml":           `cluster "prod-eu" is not in the workspace`,
		"nomothetes/dev-us/_cluster/ciliumnetworkpolicy-api.yaml":        "must not be under _cluster",
		"policies/api.yaml": "does not match the workspace layout",
	}
	for p, want := range cases {
		f := find(lintText(t, p, mpYAML("api", "shop", okSpec), opts), findings.LAYOUT001)
		if !strings.Contains(f.Observed.Detail, want) {
			t.Errorf("%s: LAYOUT-001 = %+v, want %q", p, f, want)
		}
	}
	if fs := lintText(t, "policies/api.yaml", mpYAML("api", "shop", okSpec), Options{}); has(fs, findings.LAYOUT001) {
		t.Fatal("no workspace means no layout check")
	}
}

func TestPathsAndRepoRoot(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "nomothetes", "dev-us", "shop", "ciliumnetworkpolicy-api.yaml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(mpYAML("api", "other", okSpec)), 0o644); err != nil {
		t.Fatal(err)
	}
	ws, _ := workspace.Parse([]byte(layoutWS))
	fs, err := Paths([]string{dir}, Options{Workspace: ws, RepoRoot: dir})
	if err != nil {
		t.Fatal(err)
	}
	if f := find(fs, findings.LAYOUT001); f.Observed.File != "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml" {
		t.Fatalf("finding file must be repository-relative: %+v", fs)
	}
}
