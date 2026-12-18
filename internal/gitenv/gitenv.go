// Package gitenv builds the environment of every git command nomo runs.
//
// nomo finds the repository only from --repo-root or the working directory.
// Git reads environment variables that override `git -C <root>`: GIT_DIR,
// GIT_WORK_TREE, GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY,
// GIT_ALTERNATE_OBJECT_DIRECTORIES and GIT_COMMON_DIR point it at another
// repository, work tree, index or object store, and GIT_NAMESPACE selects a
// ref namespace. Git exports GIT_DIR to hooks (in a linked worktree it names
// <main>/.git/worktrees/<name>), so a run from a hook, or any run with GIT_DIR
// exported, would read BASE from another repository than the one it lints.
// Wrong BASE content gives wrong labels: a narrowing could look like no change.
package gitenv

import (
	"slices"
	"strings"
)

// RepositoryVars are the variables Environ removes. They are removed, not set
// to empty: git treats an empty GIT_DIR as a path.
var RepositoryVars = []string{
	"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
	"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
}

// noReplace turns off refs/replace. Argo CD and Flux clone without
// refs/replace, so nomo reads the objects they would apply, never a local
// substitute.
const noReplace = "GIT_NO_REPLACE_OBJECTS"

// Environ returns a copy of env without RepositoryVars and with
// GIT_NO_REPLACE_OBJECTS=1 (any earlier value of it is dropped). Callers pass
// os.Environ() and may append their own settings.
func Environ(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if name == noReplace || slices.Contains(RepositoryVars, name) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, noReplace+"=1")
}
