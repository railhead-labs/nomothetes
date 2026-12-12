package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/render"
)

// withEnv replaces getenv for one test.
func withEnv(t *testing.T, m map[string]string) {
	t.Helper()
	old := getenv
	getenv = func(k string) string { return m[k] }
	t.Cleanup(func() { getenv = old })
}

func TestVerifyNeedsChanged(t *testing.T) {
	for _, args := range [][]string{{"verify", "-o", "json"}, {"verify", "--changed=-x", "-o", "json"}} {
		if code, _, _ := execute(args...); code != exitcode.Usage {
			t.Errorf("%v: code = %d, want 2", args, code)
		}
	}
}

func TestVerifyBlocksUnshadowedPromotion(t *testing.T) {
	withEnv(t, map[string]string{})
	dir := cliRepo(t, `{"policy.nomothetes.io/accepted": "INC-42"}`)
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || env.Kind != "VerifyResult" {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	found := false
	for _, f := range env.Findings {
		if f.Code == "CLS-001" && !f.Consented && strings.Contains(f.Observed.Detail, "not running for a pull request") {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings = %+v", env.Findings)
	}
}

func TestVerifyRejectsARecordForOtherContent(t *testing.T) {
	withEnv(t, map[string]string{})
	h := "sha256:" + strings.Repeat("a", 64)
	rec := `{"policy.nomothetes.io/promotion": "{\"labels\":[\"FirstPolicy\"],\"mp\":\"u\",\"generation\":1,\"cluster\":\"u1\",\"contentHash\":\"` + h + `\",\"evidenceDigest\":\"` + h + `\",\"storeHead\":\"` + h + `\",\"consents\":[],\"by\":\"dave\"}"}`
	dir := cliRepo(t, rec)
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	for _, f := range env.Findings {
		if f.Code == "CLS-001" && strings.Contains(f.Observed.Detail, "contentHash does not match") {
			return
		}
	}
	t.Fatalf("a record for other content must be rejected before any cluster read: %+v", env.Findings)
}

// recordFor returns a promotion annotation for cliMP's resource on cluster u1.
func recordFor(t *testing.T) string {
	t.Helper()
	h, err := render.EmbeddedHash(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
			"ingress":          []any{map[string]any{"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"app": "web"}}}}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := v1alpha1.PromotionRecord{MP: "u", Generation: 1, Cluster: "u1", ContentHash: h, EvidenceDigest: h, StoreHead: h, By: "dave"}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]string{v1alpha1.AnnotationPromotion: rec})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestVerifyUnreachableClusterIsReported(t *testing.T) {
	withEnv(t, map[string]string{})
	dir := cliRepo(t, recordFor(t))
	kubeconfig := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "--kubeconfig", kubeconfig, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || len(env.Observed.ServerMessages) != 1 || !strings.Contains(env.Observed.ServerMessages[0], `context "kind-nomo" not found`) {
		t.Fatalf("code=%d env=%+v", code, env)
	}
}

func TestVerifyGitHubEnvironmentErrors(t *testing.T) {
	event := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(event, []byte(`{"pull_request":{"number":3}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withEnv(t, map[string]string{"GITHUB_EVENT_PATH": event, "GITHUB_REPOSITORY": "org/gitops"})
	dir := cliRepo(t, "")
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	if code != exitcode.Environment || !strings.Contains(out, "GITHUB_TOKEN is not set") {
		t.Fatalf("code=%d out=%s", code, out)
	}
}
