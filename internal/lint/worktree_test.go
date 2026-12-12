package lint

import (
	"context"
	"errors"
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
	if data, ok, err := readWorkingFile(dir, "a.yaml"); err != nil || !ok || string(data) != "x" {
		t.Fatalf("regular file = %q, %v, %v", data, ok, err)
	}
	if _, ok, err := readWorkingFile(dir, "none.yaml"); err != nil || ok {
		t.Fatalf("missing file = %v, %v", ok, err)
	}
	if _, ok, err := readWorkingFile(dir, "no/such/dir.yaml"); err != nil || ok {
		t.Fatalf("missing directory = %v, %v", ok, err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readWorkingFile(dir, "link.yaml"); !ok || err == nil || !strings.Contains(err.Error(), "symlinks are never followed") {
		t.Fatalf("symlink = %v, %v", ok, err)
	}
}

// TestReadWorkingFileRefusesSymlinkedDirectories: a symlink anywhere between
// the repository root and the file is refused, not only in the last
// component, because os.Lstat follows the directories above it. The root
// itself may be a symlink (macOS /var is one).
func TestReadWorkingFileRefusesSymlinkedDirectories(t *testing.T) {
	root, elsewhere := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(elsewhere, "a.yaml"), []byte("token: secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "nomothetes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(root, "nomothetes", "dev-us")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"nomothetes/dev-us/a.yaml", "nomothetes/dev-us/none.yaml"} {
		data, ok, err := readWorkingFile(root, rel)
		if !ok || !errors.Is(err, errSymlink) || data != nil {
			t.Errorf("%s under a symlinked directory = %q, %v, %v; want errSymlink", rel, data, ok, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "nomothetes", "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := readWorkingFile(root, "nomothetes/file/a.yaml"); !ok || !errors.Is(err, errSymlink) {
		t.Errorf("a file used as a directory = %v, %v; want errSymlink", ok, err)
	}

	link := filepath.Join(t.TempDir(), "repo")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	if data, ok, err := readWorkingFile(link, "a.yaml"); err != nil || !ok || string(data) != "token: secret-value\n" {
		t.Fatalf("a symlinked repository root must still be read: %q, %v, %v", data, ok, err)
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
