package lint

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/gitenv"
)

// repositoryVarValues gives each variable gitenv removes a value that points
// git at other, a second repository. GIT_NAMESPACE names the namespace
// "other", for which repoEnvFixture writes a ref in the first repository.
func repositoryVarValues(t *testing.T, other string) map[string]string {
	t.Helper()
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
	for _, name := range gitenv.RepositoryVars {
		if values[name] == "" {
			t.Fatalf("no test value for %s", name)
		}
	}
	return values
}

// repoEnvFixture returns two repositories whose main differs. In root, main
// holds repoWS (two clusters), the policy with widerSpec and a .gitignore for
// scratch/, and the working tree narrows the policy to denySpec and holds an
// ignored scratch/p.yaml. refs/namespaces/other/refs/heads/main in root names
// an earlier commit with gitWS (one cluster) and no policy. In other, main and
// the clean working tree hold gitWS, no policy and a tracked scratch/p.yaml.
// So any mix of the two repositories changes the result: the narrowing becomes
// a first policy or a removal, or the ignored file is linted.
func repoEnvFixture(t *testing.T) (root, other *repo) {
	t.Helper()
	root = newRepo(t)
	root.write("nomothetes.yaml", gitWS)
	root.commit("decoy")
	root.git("update-ref", "refs/namespaces/other/refs/heads/main", root.git("rev-parse", "HEAD"))
	root.write("nomothetes.yaml", repoWS)
	root.write(".gitignore", "scratch/\n")
	root.write(mpPath, resourceMP(widerSpec, "", ""))
	root.commit("enforce")
	root.write(mpPath, resourceMP(denySpec, "", ""))
	root.write("scratch/p.yaml", resourceMP(okSpec, "", ""))

	other = newRepo(t)
	other.write("nomothetes.yaml", gitWS)
	other.write("scratch/p.yaml", "other\n")
	other.commit("other")
	return root, other
}

// changedSummary lists a result's findings (code and file) and its changes
// (path and labels).
func changedSummary(res *ChangedResult) string {
	var parts []string
	for _, f := range res.Findings {
		parts = append(parts, string(f.Code)+" "+f.Observed.File)
	}
	for _, c := range res.Changes {
		parts = append(parts, fmt.Sprintf("%s %v", c.Path, c.Labels))
	}
	return strings.Join(parts, "|")
}

// TestReadBaseIgnoresRepositoryVariables: nomo finds the repository only
// from --repo-root or the working directory. Git exports GIT_DIR to hooks,
// and these variables override `git -C root`, so without their removal a run
// from a hook would read BASE from another repository.
func TestReadBaseIgnoresRepositoryVariables(t *testing.T) {
	root, other := repoEnvFixture(t)
	want := root.git("rev-parse", "main")
	values := repositoryVarValues(t, other.dir)
	for _, name := range gitenv.RepositoryVars {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, values[name])
			b, err := ReadBase(context.Background(), root.dir, "main")
			if err != nil {
				t.Fatalf("ReadBase: %v", err)
			}
			if b.Rev != want || b.Workspace == nil || len(b.Workspace.Clusters) != 2 {
				t.Fatalf("Base = %+v, want Rev %s with two clusters", b, want)
			}
		})
	}
}

func TestChangedIgnoresRepositoryVariables(t *testing.T) {
	root, other := repoEnvFixture(t)
	values := repositoryVarValues(t, other.dir)
	base := root.changed("main") // no variable set
	if len(base.Changes) != 1 || base.Changes[0].Path != mpPath ||
		!slices.Equal(base.Changes[0].Labels, []classify.Label{classify.DenyOrL7, classify.Narrowing}) {
		t.Fatalf("changes = %+v, want one DenyOrL7, Narrowing change of %s", base.Changes, mpPath)
	}
	want := changedSummary(base)
	for _, name := range gitenv.RepositoryVars {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, values[name])
			res, err := Changed(context.Background(), ChangedOptions{Options: Options{RepoRoot: root.dir}, Base: "main"})
			if err != nil {
				t.Fatalf("Changed: %v", err)
			}
			if got := changedSummary(res); got != want {
				t.Fatalf("Changed = %s, want %s", got, want)
			}
		})
	}
}

// TestReadBaseIgnoresReplaceRefs: Argo CD and Flux clone without
// refs/replace, so nomo reads the objects they would apply, never a local
// substitute (GIT_NO_REPLACE_OBJECTS=1).
func TestReadBaseIgnoresReplaceRefs(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("base")
	decoy := filepath.Join(t.TempDir(), "decoy.yaml")
	if err := os.WriteFile(decoy, []byte(gitWS), 0o644); err != nil {
		t.Fatal(err)
	}
	r.git("replace", r.git("rev-parse", "main:nomothetes.yaml"), r.git("hash-object", "-w", decoy))
	if got := r.git("cat-file", "-p", "main:nomothetes.yaml"); got != strings.TrimSpace(gitWS) {
		t.Fatalf("the replace ref is not in effect for plain git: %q", got)
	}
	b, err := ReadBase(context.Background(), r.dir, "main")
	if err != nil {
		t.Fatal(err)
	}
	if b.Rev != r.git("rev-parse", "main") || b.Workspace == nil || len(b.Workspace.Clusters) != 2 {
		t.Fatalf("Base = %+v, want the committed workspace with two clusters", b)
	}
}
