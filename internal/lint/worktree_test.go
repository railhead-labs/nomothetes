package lint

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestChangedFiles(t *testing.T) {
	r := newRepo(t)
	r.write("a.yaml", "a\n")
	r.write("b.yaml", "b\n")
	r.commit("base")
	r.write("a.yaml", "changed\n")
	if err := os.Remove(filepath.Join(r.dir, "b.yaml")); err != nil {
		t.Fatal(err)
	}
	r.write("dir with space/c.yaml", "new\n")
	files, err := changedFiles(context.Background(), r.dir, r.git("rev-parse", "HEAD"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range files {
		got = append(got, string(f.Status)+" "+f.Path)
	}
	slices.Sort(got)
	if want := []string{"A dir with space/c.yaml", "D b.yaml", "M a.yaml"}; !slices.Equal(got, want) {
		t.Fatalf("changedFiles = %v, want %v", got, want)
	}
}

func TestReadWorkingFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.yaml")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if data, ok, err := readWorkingFile(p); err != nil || !ok || string(data) != "x" {
		t.Fatalf("regular file = %q, %v, %v", data, ok, err)
	}
	if _, ok, err := readWorkingFile(filepath.Join(dir, "none.yaml")); err != nil || ok {
		t.Fatalf("missing file = %v, %v", ok, err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readWorkingFile(link); !ok || err == nil || !strings.Contains(err.Error(), "symlinks are never followed") {
		t.Fatalf("symlink = %v, %v", ok, err)
	}
}

// TestResourceHistoryLiteralPath: a path from the diff is never a glob, so
// "a*.yaml" matches only that file, not ab.yaml. A runner that sets
// GIT_GLOB_PATHSPECS must not break the literal pathspec either.
func TestResourceHistoryLiteralPath(t *testing.T) {
	r := newRepo(t)
	r.write("a*.yaml", "one\n")
	r.commit("star")
	star := r.git("rev-parse", "HEAD")
	r.write("ab.yaml", "two\n")
	r.commit("ab")
	r.write("a[b].yaml", "three\n")
	r.write("a?.yaml", "four\n")
	r.commit("brackets")
	for _, env := range []string{"", "1"} {
		if env != "" {
			t.Setenv("GIT_GLOB_PATHSPECS", env)
		}
		got, err := resourceHistory(context.Background(), r.dir, "HEAD", "a*.yaml", 10)
		if err != nil || !slices.Equal(got, []string{star}) {
			t.Fatalf("GIT_GLOB_PATHSPECS=%q: history of a*.yaml = %v, %v; want only %s", env, got, err, star)
		}
	}
}
