package chart

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/version"
)

func TestHelmLint(t *testing.T) {
	for name, args := range valuesFiles() {
		if _, err := helm(t, append([]string{"lint", "--strict", chartDir, "--namespace", namespace}, args...)...); err != nil {
			t.Errorf("%s: helm lint --strict: %v", name, err)
		}
	}
}

func TestReleaseNamespaceMustBeNomothetesSystem(t *testing.T) {
	_, err := helm(t, "template", "nomothetes", chartDir, "--namespace", "other")
	if err == nil || !strings.Contains(err.Error(), "install the nomothetes chart in namespace nomothetes-system") {
		t.Fatalf("expected a namespace failure, got %v", err)
	}
}

func TestSchemaRejectsBadValues(t *testing.T) {
	cases := map[string][]string{
		"apiSources cluster":    {"--set", "networkPolicy.apiSources[0].entity=cluster"},
		"apiSources all":        {"--set", "networkPolicy.apiSources[0].entity=all"},
		"apiSources world":      {"--set", "networkPolicy.apiSources[0].entity=world"},
		"apiSources world-ipv4": {"--set", "networkPolicy.apiSources[0].entity=world-ipv4"},
		"apiSources world-ipv6": {"--set", "networkPolicy.apiSources[0].entity=world-ipv6"},
		"apiSources empty":      {"--set-json", "networkPolicy.apiSources=[]"},
		"pod source no labels":  {"--set-json", `networkPolicy.apiSources=[{"namespace":"kube-system"}]`},
		"metrics world":         {"--set", "networkPolicy.metricsSources[0].entity=world"},
		"tetragon in M0":        {"--set", "kinds.tetragonNamespaced=true"},
		"routes in M0":          {"--set", "kinds.gatewayRoutes=true"},
		"no family":             {"--set", "kinds.ciliumNamespaced=false"},
		"required without VAPs": {"--set", "admissionPolicy.enabled=false"},
		"bad namespace":         {"--set", "protectedNamespaces[0]=Kube_System"},
		"bad digest":            {"--set", "image.digest=sha256:abc"},
		"unknown value":         {"--set", "replicas=2"},
		"relay port":            {"--set", "networkPolicy.relayPort=0"},
	}
	for name, args := range cases {
		if _, err := render(t, args...); err == nil || !strings.Contains(err.Error(), "schema") {
			t.Errorf("%s: expected a schema error, got %v", name, err)
		}
	}
}

// The chart refuses clusters below the Kubernetes floor (design §12 and
// §16.3 item 1). Its constraint is the one M0.01-T29 names.
func TestChartKubeVersionIsTheFloor(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		KubeVersion string `json:"kubeVersion"`
	}
	if err := yaml.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.KubeVersion != version.ChartKubeVersion {
		t.Fatalf("Chart.yaml kubeVersion is %q, want version.ChartKubeVersion %q", meta.KubeVersion, version.ChartKubeVersion)
	}
}

// Helm applies the constraint. The minor below the floor is refused; the
// floor, a k3s build (the k3s floor host's version), an EKS build (a semver
// pre-release) and the newest envtest version render.
func TestChartRefusesClustersBelowTheFloor(t *testing.T) {
	below := fmt.Sprintf("v%d.%d.9", version.KubernetesFloorMajor, version.KubernetesFloorMinor-1)
	_, err := render(t, "--kube-version", below)
	if err == nil || !strings.Contains(err.Error(), "chart requires kubeVersion: "+version.ChartKubeVersion) {
		t.Errorf("%s: expected the kubeVersion refusal, got %v", below, err)
	}
	for _, v := range []string{"v" + version.EnvtestFloorVersion, "v1.33.13+k3s2", "v1.33.5-eks-3025e55", "v1.37.0"} {
		if _, err := render(t, "--kube-version", v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}
