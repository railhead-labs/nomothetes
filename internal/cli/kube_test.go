package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/envelope"
)

const kubeconfig = `apiVersion: v1
kind: Config
current-context: dev
clusters:
- name: dev
  cluster: {server: "https://127.0.0.1:1"}
- name: prod
  cluster: {server: "https://prod.example:6443"}
users:
- name: u
  user: {token: not-a-real-token}
contexts:
- name: dev
  context: {cluster: dev, user: u}
- name: prod
  context: {cluster: prod, user: u}
`

func writeKubeconfig(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(kubeconfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNewKubeSelectsTheNamedContext(t *testing.T) {
	k, err := NewKube(writeKubeconfig(t), "prod")
	if err != nil {
		t.Fatal(err)
	}
	if k.Context != "prod" || k.Server != "https://prod.example:6443" {
		t.Fatalf("Kube = %s %s", k.Context, k.Server)
	}
	if k.Client == nil || k.Clientset == nil || k.Dynamic == nil || k.Warnings == nil {
		t.Fatal("every client must be built")
	}
	if k.Config.WarningHandlerWithContext != k.Warnings || k.Config.WarningHandler != nil {
		t.Fatal("the warning collector must replace client-go's handler")
	}
}

func TestNewKubeNeverUsesTheCurrentContext(t *testing.T) {
	_, err := NewKube(writeKubeconfig(t), "")
	if err == nil || !strings.Contains(err.Error(), "--context is required") {
		t.Fatalf("empty context error = %v", err)
	}
}

func TestNewKubeUnknownContext(t *testing.T) {
	_, err := NewKube(writeKubeconfig(t), "staging")
	if err == nil || !strings.Contains(err.Error(), `context "staging" not found`) {
		t.Fatalf("unknown context error = %v", err)
	}
}

func TestWarningCollector(t *testing.T) {
	w := &WarningCollector{}
	w.HandleWarningHeaderWithContext(context.Background(), 299, "", "deprecated API")
	w.HandleWarningHeaderWithContext(context.Background(), 199, "", "not a 299 warning")
	env := envelope.New("X", envelope.Reported, envelope.DataPathAPIServer)
	w.DrainInto(env)
	if len(env.Observed.ServerMessages) != 1 || env.Observed.ServerMessages[0] != "deprecated API" {
		t.Fatalf("messages = %v", env.Observed.ServerMessages)
	}
	if len(w.Drain()) != 0 {
		t.Fatal("DrainInto must clear the collector")
	}
}
