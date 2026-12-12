package lint

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/gitenv"
)

// repo is a throw-away Git repository.
type repo struct {
	t   *testing.T
	dir string
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = gitEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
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

func (r *repo) write(p, content string) {
	r.t.Helper()
	full := filepath.Join(r.dir, filepath.FromSlash(p))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) commit(msg string) {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-q", "-m", msg)
}

const gitWS = "clusters:\n- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}\n"

func TestReadBase(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", gitWS)
	r.write(".nomo/ignore.yaml", "ignore:\n- {code: CNP-004, target: shop/api, reason: r, expires: \"2099-01-01\"}\n")
	r.commit("base")
	// The working tree differs; ReadBase must not see it.
	r.write("nomothetes.yaml", "clusters: []\n")
	b, err := ReadBase(context.Background(), r.dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if b.Rev != r.git("rev-parse", "HEAD") || b.Workspace == nil || len(b.Workspace.Clusters) != 1 || b.Ignore == nil || len(b.Ignore.Entries) != 1 {
		t.Fatalf("Base = %+v", b)
	}
	for _, bad := range []string{"", "--output=/tmp/x", "no-such-branch"} {
		if _, err := ReadBase(context.Background(), r.dir, bad); err == nil {
			t.Errorf("base %q must be an error", bad)
		}
	}
}

func TestReadBaseWithoutWorkspace(t *testing.T) {
	r := newRepo(t)
	r.write("README.md", "x\n")
	r.commit("base")
	b, err := ReadBase(context.Background(), r.dir, "main")
	if err != nil || b.Workspace != nil || b.Ignore != nil {
		t.Fatalf("Base = %+v, %v", b, err)
	}
	r.write("nomothetes.yaml", "clusters: [{name: Bad_Name}]\n")
	r.commit("broken workspace")
	if _, err := ReadBase(context.Background(), r.dir, "main"); err == nil || !strings.Contains(err.Error(), "nomothetes.yaml") {
		t.Fatalf("a broken base workspace must be an error: %v", err)
	}
}

func TestReadRevFiles(t *testing.T) {
	r := newRepo(t)
	r.write("a.yaml", "one\n")
	r.write("dir/b.yaml", "two\n")
	r.commit("base")
	got, err := readRevFiles(context.Background(), r.dir, "HEAD", []string{"a.yaml", "missing.yaml", "dir", "dir/b.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if string(got["a.yaml"]) != "one\n" || string(got["dir/b.yaml"]) != "two\n" || len(got) != 2 {
		t.Fatalf("readRevFiles = %q", got)
	}
	if _, err := readRevFiles(context.Background(), r.dir, "HEAD", []string{"bad\nname"}); err == nil {
		t.Fatal("a path with a line break must be refused")
	}
}

// git answers a missing "HEAD:my file.yaml" with "HEAD:my file.yaml missing",
// which has three fields, like the header of an object that exists.
func TestReadRevFilesMissingPathWithSpace(t *testing.T) {
	r := newRepo(t)
	r.write("with space.yaml", "one\n")
	r.commit("base")
	got, err := readRevFiles(context.Background(), r.dir, "HEAD", []string{"my file.yaml", "with space.yaml", "a b c.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	if string(got["with space.yaml"]) != "one\n" || len(got) != 1 {
		t.Fatalf("readRevFiles = %q", got)
	}
}
