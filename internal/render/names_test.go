package render

import (
	"errors"
	"fmt"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

const h = "sha256:c3f9a1d2e5b60000000000000000000000000000000000000000000000000000"

func TestCandidateAndProbeNames(t *testing.T) {
	got, err := CandidateName("api-ingress", h)
	if err != nil || got != "api-ingress-nmt-cc3f9a1" {
		t.Fatalf("CandidateName = %q, %v", got, err)
	}
	if _, err := CandidateName("api", "c3f9a1"); err == nil {
		t.Fatal("CandidateName must reject a bare hex hash")
	}
	if ProbeName("api-ingress") != "api-ingress-nmt-probe" {
		t.Fatal("ProbeName is wrong")
	}
}

func TestIsReservedName(t *testing.T) {
	for name, want := range map[string]bool{
		"nmt-visibility": true, "api-nmt-c123456": true, "api-nmt-probe": true,
		"api": false, "nmtx": false, "api-nmt": false,
	} {
		if IsReservedName(name) != want {
			t.Errorf("IsReservedName(%q) = %v", name, !want)
		}
	}
}

func TestCandidateLogValue(t *testing.T) {
	if got := CandidateLogValue("6f1c2a7e-0000-4000-8000-000000000001"); got != "nmt:c:6f1c2a7e" {
		t.Fatalf("CandidateLogValue = %q", got)
	}
}

func TestOwner(t *testing.T) {
	mp := &v1alpha1.ManagedPolicy{}
	mp.Name, mp.Namespace, mp.UID = "api", "shop", "uid-1"
	o := OwnerOf(mp)
	if o != (Owner{Kind: "ManagedPolicy", Namespace: "shop", Name: "api", UID: "uid-1"}) {
		t.Fatalf("OwnerOf = %+v", o)
	}
	if o.LabelValue() != "shop.api" {
		t.Fatalf("LabelValue = %q", o.LabelValue())
	}
	ref := o.OwnerReference()
	if ref == nil || ref.APIVersion != "policy.nomothetes.io/v1alpha1" || !*ref.Controller || !*ref.BlockOwnerDeletion {
		t.Fatalf("OwnerReference = %+v", ref)
	}
	o.UID = ""
	if o.OwnerReference() != nil {
		t.Fatal("no uid means no ownerReference")
	}
}

func TestResultChildren(t *testing.T) {
	r := &Result{Candidate: &Child{Role: v1alpha1.RoleCandidate}}
	if len(r.Children()) != 1 || r.Children()[0].Role != v1alpha1.RoleCandidate {
		t.Fatal("Children must skip nil children")
	}
}

func TestInvalidSpecError(t *testing.T) {
	err := fmt.Errorf("wrap: %w", &InvalidSpecError{Path: "spec.resource.metadata.finalizers", Message: "embedded finalizers are not allowed"})
	if !IsInvalidSpec(err) || IsInvalidSpec(errors.New("other")) {
		t.Fatal("IsInvalidSpec is wrong")
	}
	if err.Error() != "wrap: spec.resource.metadata.finalizers: embedded finalizers are not allowed" {
		t.Fatalf("Error = %q", err.Error())
	}
}

func TestContentHashIgnoresNameAndOwner(t *testing.T) {
	a := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "a", "namespace": "x", "labels": map[string]any{"k": "v"}},
		"spec":     map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}},
	}}
	b := a.DeepCopy()
	b.SetName("b-nmt-c000000")
	b.SetNamespace("y")
	ha, err := ContentHash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, _ := ContentHash(b)
	if ha != hb || !v1alpha1.IsSHA256Ref(ha) {
		t.Fatalf("ContentHash must ignore name and namespace: %s %s", ha, hb)
	}
	b.SetLabels(map[string]string{"k": "other"})
	hb, _ = ContentHash(b)
	if ha == hb {
		t.Fatal("ContentHash must cover labels")
	}
}

func TestEmbeddedHashIgnoresMetadata(t *testing.T) {
	a := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "a", "labels": map[string]any{"k": "v"}},
		"spec":     map[string]any{"endpointSelector": map[string]any{}},
	}}
	b := a.DeepCopy()
	b.SetLabels(nil)
	ha, _ := EmbeddedHash(a)
	hb, _ := EmbeddedHash(b)
	if ha != hb {
		t.Fatal("EmbeddedHash must ignore metadata")
	}
	b.Object["spec"] = map[string]any{"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "x"}}}
	hb, _ = EmbeddedHash(b)
	if ha == hb {
		t.Fatal("EmbeddedHash must cover spec")
	}
}
