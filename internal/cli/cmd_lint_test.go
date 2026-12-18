package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/gitenv"
)

const cliWS = `clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
gates:
  bypassApprovers: ["carol"]
`

const cliMPPath = "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"

// cliMP is a ManagedPolicy with one ingress rule as resource or candidate.
func cliMP(role, annotations string) string {
	s := "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata:\n  name: api\n  namespace: shop\n"
	if annotations != "" {
		s += "  annotations: " + annotations + "\n"
	}
	return s + "spec:\n  " + role + ":\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n" +
		"    spec:\n      endpointSelector: {matchLabels: {app: api}}\n      ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]\n"
}

// cliRepo makes a Git repository with the workspace and a candidate-only
// policy committed, then promotes the policy in the working tree.
func cliRepo(t *testing.T, annotations string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = gitEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(p, s string) {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git("init", "-q", "-b", "main")
	write("nomothetes.yaml", cliWS)
	write(cliMPPath, cliMP("candidate", ""))
	git("add", "-A")
	git("commit", "-q", "-m", "candidate")
	write(cliMPPath, cliMP("resource", annotations))
	return dir
}

// gitEnv is the environment for a test's own git commands: no global or
// system configuration, and none of the variables that point git at another
// repository, work tree, index or object store (gitenv.RepositoryVars, the
// list nomo's own git commands drop). Those override -C, so a test run from a
// Git hook, which exports GIT_DIR and GIT_INDEX_FILE, would otherwise write to
// the outer repository. Unlike gitenv.Environ it leaves refs/replace on, so a
// test can check that a replace ref works for plain git.
func gitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); slices.Contains(gitenv.RepositoryVars, name) {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
}

type lintEnvelope struct {
	Kind     string `json:"kind"`
	ExitCode int    `json:"exitCode"`
	Items    []struct {
		Labels   []string `json:"labels"`
		Observed struct {
			File string `json:"file"`
			Name string `json:"name"`
		} `json:"observed"`
	} `json:"items"`
	Findings []struct {
		Code      string `json:"code"`
		Consented bool   `json:"consented"`
		Observed  struct {
			File   string `json:"file"`
			Detail string `json:"detail"`
		} `json:"observed"`
	} `json:"findings"`
	Observed struct {
		ServerMessages []string `json:"serverMessages"`
	} `json:"observed"`
}

func decode(t *testing.T, out string) lintEnvelope {
	t.Helper()
	var env lintEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	return env
}

func TestLintUsage(t *testing.T) {
	for _, args := range [][]string{{"lint", "-o", "json"}, {"lint", "x.yaml", "--cilium-minor", "17", "-o", "json"}, {"lint", "--changed=-x", "-o", "json"}} {
		if code, _, _ := execute(args...); code != exitcode.Usage {
			t.Errorf("%v: code = %d, want 2", args, code)
		}
	}
}

func TestLintFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "p.yaml")
	text := strings.Replace(cliMP("candidate", ""), "ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]", "ingress: [{}]", 1)
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := execute("lint", p, "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != 0 || env.Kind != "LintResult" || len(env.Findings) != 1 || env.Findings[0].Code != "CNP-004" || env.Findings[0].Observed.File != "p.yaml" {
		t.Fatalf("code=%d env=%+v", code, env)
	}
}

func TestLintChanged(t *testing.T) {
	dir := cliRepo(t, "")
	code, out, _ := execute("lint", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || len(env.Items) != 1 || env.Items[0].Labels[0] != "FirstPolicy" || env.Items[0].Observed.File != cliMPPath {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	code, out, _ = execute("lint", filepath.Join(dir, "docs"), "--changed", "main", "--repo-root", dir, "-o", "json")
	if env := decode(t, out); code != 0 || len(env.Items) != 0 || len(env.Findings) != 0 {
		t.Fatalf("a path filter outside the change must drop it: code=%d env=%+v", code, env)
	}
}

func TestLintGitHubBypassBanner(t *testing.T) {
	dir := cliRepo(t, `{"policy.nomothetes.io/accepted": "INC-42 restore egress"}`)
	_, out, _ := execute("lint", "--changed", "main", "--repo-root", dir, "-o", "github")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := "::warning file=" + strings.ReplaceAll(cliMPPath, ":", "%3A") + ",title=GATE BYPASSED::GATE BYPASSED BY ANNOTATION: INC-42 restore egress (shop/api)"
	if lines[0] != want {
		t.Fatalf("first line = %q\nwant         %q\nall:\n%s", lines[0], want, out)
	}
}
