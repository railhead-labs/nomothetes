// Package chart tests charts/nomothetes with the helm binary: lint, schema,
// rendered objects, and that the rendered VAPs equal what the operator
// compiles in. Tests skip when helm is not on PATH, unless
// NOMO_REQUIRE_HELM=1 (CI and `make chart-test` set it).
package chart

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

const (
	chartDir  = "../../charts/nomothetes"
	namespace = "nomothetes-system"
)

func requireHelm(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		if os.Getenv("NOMO_REQUIRE_HELM") != "" {
			t.Fatal("helm is not on PATH and NOMO_REQUIRE_HELM is set")
		}
		t.Skip("helm is not on PATH")
	}
}

// helm runs the helm binary and returns stdout, or an error with stderr.
func helm(t *testing.T, args ...string) ([]byte, error) {
	t.Helper()
	requireHelm(t)
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("helm", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, errors.New(stderr.String())
	}
	return stdout.Bytes(), nil
}

// render runs helm template in namespace nomothetes-system with extra
// arguments, for example "-f", "testdata/full.yaml".
func render(t *testing.T, args ...string) ([]*unstructured.Unstructured, error) {
	t.Helper()
	out, err := helm(t, append([]string{"template", "nomothetes", chartDir, "--namespace", namespace}, args...)...)
	if err != nil {
		return nil, err
	}
	return decode(t, out), nil
}

func mustRender(t *testing.T, args ...string) []*unstructured.Unstructured {
	t.Helper()
	objs, err := render(t, args...)
	if err != nil {
		t.Fatalf("helm template %v: %v", args, err)
	}
	return objs
}

func decode(t *testing.T, out []byte) []*unstructured.Unstructured {
	t.Helper()
	var objs []*unstructured.Unstructured
	r := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(out)))
	for {
		doc, err := r.Read()
		if errors.Is(err, io.EOF) {
			return objs
		}
		if err != nil {
			t.Fatal(err)
		}
		// Strict: a duplicate key is an error. kubectl and Helm would keep
		// one of the values silently; kustomize refuses the document.
		var m map[string]any
		if err := yaml.UnmarshalStrict(doc, &m); err != nil {
			t.Fatalf("decode: %v\n%s", err, doc)
		}
		if len(m) == 0 {
			continue
		}
		objs = append(objs, &unstructured.Unstructured{Object: m})
	}
}

// find returns the rendered object of kind and name, or nil.
func find(objs []*unstructured.Unstructured, kind, name string) *unstructured.Unstructured {
	for _, o := range objs {
		if o.GetKind() == kind && o.GetName() == name {
			return o
		}
	}
	return nil
}

func mustFind(t *testing.T, objs []*unstructured.Unstructured, kind, name string) *unstructured.Unstructured {
	t.Helper()
	o := find(objs, kind, name)
	if o == nil {
		t.Fatalf("%s %s not rendered", kind, name)
	}
	return o
}

func ofKind(objs []*unstructured.Unstructured, kind string) []*unstructured.Unstructured {
	var out []*unstructured.Unstructured
	for _, o := range objs {
		if o.GetKind() == kind {
			out = append(out, o)
		}
	}
	return out
}

func valuesFiles() map[string][]string {
	return map[string][]string{
		"default": nil,
		"full":    {"-f", filepath.Join("testdata", "full.yaml")},
		"minimal": {"-f", filepath.Join("testdata", "minimal.yaml")},
	}
}
