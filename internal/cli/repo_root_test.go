package cli

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/nomothetes/nomothetes/internal/gitenv"
)

// TestResolveRepoRootIgnoresRepositoryVariables: without --repo-root, nomo
// finds the repository from the working directory only. GIT_DIR (which Git
// exports to hooks) and the other repository variables would point
// `git rev-parse --show-toplevel` at another repository, or make it print the
// working directory instead of the top level.
func TestResolveRepoRootIgnoresRepositoryVariables(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root, other := t.TempDir(), t.TempDir()
	for _, d := range []string{root, other} {
		cmd := exec.Command("git", "-C", d, "init", "-q", "-b", "main")
		cmd.Env = gitEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, out)
		}
	}
	sub := filepath.Join(root, "nomothetes", "dev-us")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	want, err := filepath.EvalSymlinks(root) // git prints the physical path (macOS /var is a symlink)
	if err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join(other, ".git")
	values := map[string]string{
		"GIT_DIR":                          gitDir,
		"GIT_WORK_TREE":                    other,
		"GIT_INDEX_FILE":                   filepath.Join(gitDir, "index"),
		"GIT_OBJECT_DIRECTORY":             filepath.Join(gitDir, "objects"),
		"GIT_ALTERNATE_OBJECT_DIRECTORIES": filepath.Join(gitDir, "objects"),
		"GIT_COMMON_DIR":                   gitDir,
		"GIT_NAMESPACE":                    "other",
	}
	t.Chdir(sub)
	for _, name := range gitenv.RepositoryVars {
		t.Run(name, func(t *testing.T) {
			if values[name] == "" {
				t.Fatalf("no test value for %s", name)
			}
			t.Setenv(name, values[name])
			got, err := resolveRepoRoot(context.Background(), "", true)
			if err != nil || got != want {
				t.Fatalf("resolveRepoRoot = %q, %v; want %q", got, err, want)
			}
		})
	}
}
