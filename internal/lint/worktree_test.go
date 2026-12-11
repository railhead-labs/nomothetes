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
