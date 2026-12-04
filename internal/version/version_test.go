package version

import (
	"runtime"
	"testing"
)

func TestGetDefaults(t *testing.T) {
	got := Get()
	if got.Version != "dev" {
		t.Fatalf("Version = %q, want %q", got.Version, "dev")
	}
	if got.Commit != "unknown" {
		t.Fatalf("Commit = %q, want %q", got.Commit, "unknown")
	}
	if got.Go != runtime.Version() {
		t.Fatalf("Go = %q, want %q", got.Go, runtime.Version())
	}
}

func TestStringIncludesVersionAndCommit(t *testing.T) {
	got := Get().String()
	want := "dev (commit unknown, built unknown, " + runtime.Version() + ")"
	if got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
