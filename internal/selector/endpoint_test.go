package selector

import (
	"errors"
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func cep(ns, name string, id int64, labels ...string) *unstructured.Unstructured {
	ls := make([]any, len(labels))
	for i, l := range labels {
		ls[i] = l
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumEndpoint",
		"metadata":   map[string]any{"namespace": ns, "name": name},
		"status":     map[string]any{"identity": map[string]any{"id": id, "labels": ls}},
	}}
}

func TestEndpointFromCEP(t *testing.T) {
	got, err := EndpointFromCEP(cep("shop", "api-1", 4242, "k8s:io.kubernetes.pod.namespace=shop", "k8s:app=api"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Namespace != "shop" || got.Name != "api-1" || got.Identity != 4242 {
		t.Fatalf("EndpointFromCEP = %+v", got)
	}
	if !slices.Equal(got.Labels, []string{"k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop"}) {
		t.Fatalf("labels must be sorted: %q", got.Labels)
	}
}

func TestEndpointFromCEPWithoutIdentity(t *testing.T) {
	c := cep("shop", "new-1", 1)
	unstructured.RemoveNestedField(c.Object, "status")
	if _, err := EndpointFromCEP(c); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("err = %v, want ErrNoIdentity", err)
	}
}

// Cilium drops an identity id of 0 from status.identity (omitempty), so an
// identity without an id is no identity yet.
func TestEndpointFromCEPIdentityWithoutID(t *testing.T) {
	c := cep("shop", "new-1", 1, "k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop")
	unstructured.RemoveNestedField(c.Object, "status", "identity", "id")
	if _, found, _ := unstructured.NestedMap(c.Object, "status", "identity"); !found {
		t.Fatal("the fixture must keep status.identity")
	}
	if _, err := EndpointFromCEP(c); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("err = %v, want ErrNoIdentity", err)
	}
}

func TestEndpointFromCEPRejects(t *testing.T) {
	wrongKind := cep("shop", "a", 1)
	wrongKind.SetKind("Pod")
	badID := cep("shop", "a", 1)
	_ = unstructured.SetNestedField(badID.Object, "12", "status", "identity", "id")
	for name, c := range map[string]*unstructured.Unstructured{"wrong kind": wrongKind, "string id": badID} {
		if _, err := EndpointFromCEP(c); err == nil || errors.Is(err, ErrNoIdentity) {
			t.Errorf("%s: err = %v, want a decode error", name, err)
		}
	}
}
