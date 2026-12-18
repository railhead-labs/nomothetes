package render

import (
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

func TestMarkProtected(t *testing.T) {
	r, err := Render(mpOwner, spec(cnpL4, cnpL4Wider), Options{})
	if err != nil {
		t.Fatal(err)
	}
	oldName := r.Candidate.Object.GetName()
	oldHash := r.Primary.RenderedHash
	if err := MarkProtected(r); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Children() {
		if c.Object.GetLabels()[v1alpha1.LabelProtected] != "true" {
			t.Errorf("%s has no protected label", c.Role)
		}
		if c.Object.GetLabels()[v1alpha1.LabelOwner] != "shop.api" {
			t.Errorf("%s lost its owner label", c.Role)
		}
		if h, _ := ContentHash(c.Object); c.RenderedHash != h {
			t.Errorf("%s: RenderedHash is stale", c.Role)
		}
	}
	if r.Primary.RenderedHash == oldHash {
		t.Error("the label is content, so the primary's hash must change")
	}
	wantName, _ := CandidateName("api", r.Candidate.RenderedHash)
	if r.Candidate.Object.GetName() != wantName || wantName == oldName {
		t.Errorf("candidate name = %s, want %s (not %s)", r.Candidate.Object.GetName(), wantName, oldName)
	}
	if r.Primary.Object.GetName() != "api" {
		t.Error("the primary keeps its name")
	}
	probe, err := Probe(r.Primary)
	if err != nil || probe.Object.GetLabels()[v1alpha1.LabelProtected] != "true" {
		t.Fatalf("the probe must inherit the label: %v", err)
	}
	again := r.Candidate.Object.GetName()
	if err := MarkProtected(r); err != nil || r.Candidate.Object.GetName() != again {
		t.Fatalf("MarkProtected must be idempotent: %v", err)
	}
	if err := MarkProtected(nil); err == nil {
		t.Fatal("nil Result must fail")
	}
}

func TestEmbeddedProtectedLabelIsNotCopied(t *testing.T) {
	withLabel := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy",
		"metadata":{"labels":{"policy.nomothetes.io/protected":"true"}},
		"spec":{"endpointSelector":{},"ingress":[{}]}}`
	r, err := Render(mpOwner, spec(withLabel, ""), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Primary.Object.GetLabels()[v1alpha1.LabelProtected]; ok {
		t.Fatal("an author must not be able to set the protected label")
	}
}
