package gitenv

import (
	"slices"
	"testing"
)

// TestRepositoryVars pins the variables nomo removes from the environment of
// every git command it runs.
func TestRepositoryVars(t *testing.T) {
	want := []string{
		"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
	}
	if !slices.Equal(RepositoryVars, want) {
		t.Fatalf("RepositoryVars = %q, want %q", RepositoryVars, want)
	}
}

// TestEnviron checks that each variable is removed, an empty value included
// (git treats an empty GIT_DIR as a path), and that GIT_NO_REPLACE_OBJECTS=1
// replaces any value the caller had.
func TestEnviron(t *testing.T) {
	for _, name := range RepositoryVars {
		for _, value := range []string{"/other/.git", ""} {
			in := []string{"PATH=/bin", name + "=" + value, "HOME=/home/u"}
			got := Environ(in)
			if want := []string{"PATH=/bin", "HOME=/home/u", "GIT_NO_REPLACE_OBJECTS=1"}; !slices.Equal(got, want) {
				t.Errorf("%s=%q: Environ = %q, want %q", name, value, got, want)
			}
			if in[1] != name+"="+value {
				t.Errorf("%s: Environ modified its input: %q", name, in)
			}
		}
	}
	got := Environ([]string{"GIT_DIRS=x", "GIT_TERMINAL_PROMPT=0", "GIT_NO_REPLACE_OBJECTS=0", "GIT_DIR=/a", "GIT_DIR=/b", "NOEQUALS"})
	if want := []string{"GIT_DIRS=x", "GIT_TERMINAL_PROMPT=0", "NOEQUALS", "GIT_NO_REPLACE_OBJECTS=1"}; !slices.Equal(got, want) {
		t.Errorf("Environ = %q, want %q", got, want)
	}
	if got := Environ(nil); !slices.Equal(got, []string{"GIT_NO_REPLACE_OBJECTS=1"}) {
		t.Errorf("Environ(nil) = %q", got)
	}
}
