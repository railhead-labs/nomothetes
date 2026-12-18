package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--version"}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	if !strings.HasPrefix(out.String(), "nomothetes-operator dev (commit ") {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestBadFlagIsUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"--no-such-flag"}, &out, &errOut); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

// -h and --help print the usage and exit 0, as Go's flag package does with
// ExitOnError.
func TestHelpExitsZero(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		var out, errOut bytes.Buffer
		if code := run([]string{arg}, &out, &errOut); code != 0 {
			t.Fatalf("%s: exit %d, want 0", arg, code)
		}
		if !strings.Contains(errOut.String(), "-health-probe-bind-address") {
			t.Fatalf("%s: stderr = %q, want the usage", arg, errOut.String())
		}
	}
}

// Every run logs to its own stderr. controller-runtime honours only the first
// ctrl.SetLogger in a process, so this test must pass whichever run came
// first in the package (run it alone with -run, and in the full package).
func TestMissingConfigFails(t *testing.T) {
	var out, errOut bytes.Buffer
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	if code := run([]string{"--config", missing}, &out, &errOut); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "loading the configuration failed") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

// --kubeconfig is controller-runtime's flag. It registers it only on
// flag.CommandLine, so run registers it on its own FlagSet. A missing
// configuration file still fails with 1, for the configuration.
func TestKubeconfigFlagParses(t *testing.T) {
	var out, errOut bytes.Buffer
	dir := t.TempDir()
	code := run([]string{"--kubeconfig", filepath.Join(dir, "kubeconfig"), "--config", filepath.Join(dir, "absent.yaml")}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit %d, want 1 (2 means --kubeconfig was rejected); stderr %q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "loading the configuration failed") {
		t.Fatalf("stderr = %q", errOut.String())
	}
}

// ctrl.GetConfig honours --kubeconfig: the file named there is the one that
// fails. KUBECONFIG names a different missing file, so no run of this test
// can reach a real cluster.
func TestKubeconfigFlagIsUsed(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KUBECONFIG", filepath.Join(dir, "env-kubeconfig"))
	config := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(config, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"--config", config, "--kubeconfig", filepath.Join(dir, "flag-kubeconfig")}, &out, &errOut)
	if code != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", code, errOut.String())
	}
	if !strings.Contains(errOut.String(), "no Kubernetes configuration") || !strings.Contains(errOut.String(), "flag-kubeconfig") {
		t.Fatalf("stderr = %q, want the error for the --kubeconfig file", errOut.String())
	}
}
