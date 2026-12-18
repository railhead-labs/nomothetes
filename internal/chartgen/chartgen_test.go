package chartgen

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

func TestGeneratedFilesAreCurrent(t *testing.T) {
	files, err := Generate(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 {
		t.Fatalf("Generate returned %d files, want 4", len(files))
	}
	for path, want := range files {
		got, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			t.Fatalf("%s: %v (run `make chart`)", path, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale: run `make chart` and commit the result", path)
		}
	}
}

func TestCRDTemplatesCarryKeepAnnotations(t *testing.T) {
	files, err := Generate(root)
	if err != nil {
		t.Fatal(err)
	}
	b := string(files[filepath.Join(TemplatesDir, "crd-managedpolicies.yaml")])
	for _, want := range []string{
		"helm.sh/resource-policy: keep",
		"argocd.argoproj.io/sync-options: Prune=false,Delete=false",
		"kustomize.toolkit.fluxcd.io/prune: disabled",
		"name: managedpolicies.policy.nomothetes.io",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("CRD template lacks %q", want)
		}
	}
}

func TestFamilyRBACGrantsOnlyFamilyKinds(t *testing.T) {
	b := string(familyRBAC())
	for _, want := range []string{
		"{{- if .Values.kinds.ciliumNamespaced }}",
		`resources: ["ciliumnetworkpolicies"]`,
		"name: nomothetes-operator-ciliumclusterwide",
		`resources: ["httproutes", "grpcroutes", "tcproutes", "tlsroutes"]`,
	} {
		if !strings.Contains(b, want) {
			t.Errorf("family RBAC lacks %q", want)
		}
	}
	for _, banned := range []string{"secrets", `"*"`, "patch", "escalate", "bind"} {
		if strings.Contains(b, banned) {
			t.Errorf("family RBAC contains %q", banned)
		}
	}
}
