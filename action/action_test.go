// Package action_test checks the composite GitHub Action in this directory.
package action_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

type actionFile struct {
	Runs struct {
		Using string `json:"using"`
		Steps []struct {
			Uses string            `json:"uses"`
			Run  string            `json:"run"`
			Env  map[string]string `json:"env"`
		} `json:"steps"`
	} `json:"runs"`
}

var pinned = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9-]+@[0-9a-f]{40}$`)

func TestActionPinsUsesAndNeverInterpolatesIntoRun(t *testing.T) {
	data, err := os.ReadFile("action.yml")
	if err != nil {
		t.Fatal(err)
	}
	var a actionFile // name, description and inputs are not checked here
	if err := yaml.Unmarshal(data, &a); err != nil {
		t.Fatal(err)
	}
	if a.Runs.Using != "composite" || len(a.Runs.Steps) != 3 {
		t.Fatalf("runs = %+v", a.Runs)
	}
	for i, s := range a.Runs.Steps {
		if s.Uses != "" && !pinned.MatchString(s.Uses) {
			t.Errorf("step %d: uses %q is not pinned to a full commit SHA", i, s.Uses)
		}
		if strings.Contains(s.Run, "${{") {
			t.Errorf("step %d: run interpolates an expression; pass it through env instead: %q", i, s.Run)
		}
	}
}

// bash runs a script with a clean environment plus env.
func bash(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
	cmd := exec.Command("bash", args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInstallChecksum(t *testing.T) {
	f := filepath.Join(t.TempDir(), "nomo")
	if err := os.WriteFile(f, []byte("binary"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("binary"))
	good := hex.EncodeToString(sum[:])
	if out, err := bash(t, nil, "-c", `source ./install.sh && check_sha256 "$0" "$1"`, f, good); err != nil {
		t.Fatalf("matching checksum failed: %v\n%s", err, out)
	}
	out, err := bash(t, nil, "-c", `source ./install.sh && check_sha256 "$0" "$1"`, f, strings.Repeat("0", 64))
	if err == nil || !strings.Contains(out, "nomo checksum mismatch") {
		t.Fatalf("a wrong checksum must fail: %v\n%s", err, out)
	}
}

func TestInstallRejectsBadInputsBeforeDownloading(t *testing.T) {
	dir := t.TempDir()
	// A stub curl first on PATH: its marker in the output means a download
	// started, so the check under test did not fire first. os/exec keeps the
	// last of duplicate Env entries, so this PATH replaces the helper's.
	stubs := t.TempDir()
	const called = "stub curl was called"
	stub := "#!/usr/bin/env bash\necho '" + called + "'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(stubs, "curl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	path := "PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH")
	cases := map[string]struct {
		env  []string
		want string
	}{
		"http url":   {[]string{"NOMO_URL=http://example.com/nomo", "NOMO_SHA256=" + strings.Repeat("a", 64)}, "nomo-url must start with https://"},
		"bad sha":    {[]string{"NOMO_URL=https://example.com/nomo", "NOMO_SHA256=ABC"}, "nomo-sha256 must be 64 lowercase hex characters"},
		"no bin dir": {[]string{"NOMO_URL=https://example.com/nomo"}, "NOMO_BIN_DIR is required"},
	}
	for name, c := range cases {
		env := append([]string{path}, c.env...)
		if name != "no bin dir" {
			env = append(env, "NOMO_BIN_DIR="+dir)
		}
		out, err := bash(t, env, "./install.sh")
		if err == nil || !strings.Contains(out, c.want) || strings.Contains(out, called) {
			t.Errorf("%s: want a failure with %q and no download, got %v:\n%s", name, c.want, err, out)
		}
	}
}

func TestRunBuildsTheCommandLine(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "nomo")
	script := "#!/usr/bin/env bash\necho \"token=${GITHUB_TOKEN:-unset} args=$*\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		env  []string
		want string
	}{
		{[]string{"NOMO_COMMAND=lint", "NOMO_DEFAULT_BASE_REF=main", "GITHUB_TOKEN=t"}, "token=unset args=lint --changed origin/main -o github"},
		{[]string{"NOMO_COMMAND=verify", "NOMO_BASE=origin/release-1", "NOMO_CILIUM_MINOR=18", "NOMO_KUBECONFIG=/k", "GITHUB_TOKEN=t"},
			"token=t args=verify --changed origin/release-1 -o github --cilium-minor 18 --kubeconfig /k"},
	}
	for _, c := range cases {
		out, err := bash(t, append(c.env, "NOMO_BIN="+fake), "./run.sh")
		if err != nil || strings.TrimSpace(out) != c.want {
			t.Errorf("env %v: %v\n%s\nwant %s", c.env, err, out, c.want)
		}
	}
	for _, env := range [][]string{
		{"NOMO_COMMAND=apply", "NOMO_DEFAULT_BASE_REF=main"},
		{"NOMO_COMMAND=lint", "NOMO_BASE=main;rm -rf /"},
		{"NOMO_COMMAND=lint", "NOMO_BASE=--output=x"},
		{"NOMO_COMMAND=lint"},
	} {
		if out, err := bash(t, append(env, "NOMO_BIN="+fake), "./run.sh"); err == nil {
			t.Errorf("env %v: want a failure, got:\n%s", env, out)
		}
	}
	// "-x" and "--x" pass the character check; only the leading-dash rule
	// keeps them from reaching nomo as an option, and its message says so.
	// A base with another character gets the character message.
	const charMsg = "base may hold only letters, digits, '.', '_', '/' and '-'"
	for base, want := range map[string]string{
		"-x":            "base must not start with '-'",
		"--x":           "base must not start with '-'",
		"main;rm -rf /": charMsg,
	} {
		out, err := bash(t, []string{"NOMO_COMMAND=lint", "NOMO_BASE=" + base, "NOMO_BIN=" + fake}, "./run.sh")
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || strings.Contains(out, "args=") || strings.TrimSpace(out) != want {
			t.Errorf("base %q: want exit 2 with %q before nomo runs, got %v:\n%s", base, want, err, out)
		}
	}
}
