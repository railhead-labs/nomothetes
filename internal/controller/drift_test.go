package controller

import (
	"math"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

func cnpObj(spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "api", "namespace": "shop", "resourceVersion": "7"},
		"spec":     spec,
	}}
}

func TestSameContentIsSymmetric(t *testing.T) {
	a := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}})
	b := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}})
	b.SetResourceVersion("99")
	if !sameContent(a, b) {
		t.Fatal("metadata differences do not count")
	}
	b.Object["spec"].(map[string]any)["egress"] = []any{map[string]any{}}
	if sameContent(a, b) || sameContent(b, a) {
		t.Fatal("an added field must count in both directions")
	}
	c := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}})
	c.Object["specs"] = []any{map[string]any{}}
	if sameContent(a, c) {
		t.Fatal("specs must be compared")
	}
}

func TestDriftPathsBothDirections(t *testing.T) {
	want := cnpObj(map[string]any{"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}}, "ingress": []any{map[string]any{}}})
	live := cnpObj(map[string]any{"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "x"}}, "egress": []any{map[string]any{}}})
	got := driftPaths(want, live)
	want2 := []string{"spec.egress", "spec.endpointSelector.matchLabels.app", "spec.ingress"}
	if !slices.Equal(got, want2) {
		t.Fatalf("driftPaths = %v, want %v", got, want2)
	}
}

func TestMissingPaths(t *testing.T) {
	rendered := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "description": "x"})
	stored := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "defaulted": true})
	if got := missingPaths(rendered, stored); !slices.Equal(got, []string{"spec.description"}) {
		t.Fatalf("missingPaths = %v", got)
	}
}

func TestFieldManagers(t *testing.T) {
	u := cnpObj(map[string]any{})
	u.SetManagedFields([]metav1.ManagedFieldsEntry{
		{Manager: v1alpha1.FieldManagerOperator}, {Manager: "kubectl-edit"}, {Manager: "argocd"}, {Manager: "kubectl-edit"},
	})
	if got := fieldManagers(u); !slices.Equal(got, []string{"argocd", "kubectl-edit"}) {
		t.Fatalf("fieldManagers = %v", got)
	}
}

func TestDriftTrackerWindow(t *testing.T) {
	d := newDriftTracker(time.Hour)
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i := range 5 {
		d.add("u", t0.Add(time.Duration(i)*time.Minute))
	}
	if n := d.count("u", t0.Add(10*time.Minute)); n != 5 {
		t.Fatalf("count = %d, want 5", n)
	}
	if got := d.expiresIn("u", t0.Add(10*time.Minute)); got != 50*time.Minute {
		t.Fatalf("expiresIn = %v, want 50m", got)
	}
	if n := d.count("u", t0.Add(60*time.Minute+30*time.Second)); n != 4 {
		t.Fatalf("count after the first one ages out = %d, want 4", n)
	}
	d.forget("u")
	if n := d.count("u", t0); n != 0 {
		t.Fatal("forget must drop the history")
	}
}

func TestDriftTrackerSeedOnlyOnce(t *testing.T) {
	d := newDriftTracker(time.Hour)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	d.seed("u", 5, now.Add(-10*time.Minute), now)
	if d.count("u", now) != 5 {
		t.Fatal("seed must restore the count")
	}
	d.seed("u", 9, now, now)
	if d.count("u", now) != 5 {
		t.Fatal("a second seed must be ignored")
	}
	d.seed("old", 5, now.Add(-2*time.Hour), now)
	if d.count("old", now) != 0 {
		t.Fatal("a seed outside the window must be ignored")
	}
}

func TestDriftTrackerSeedIsCapped(t *testing.T) {
	d := newDriftTracker(time.Hour)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	// status.drift.corrections1h has no maximum; a huge value must not
	// make seed allocate one entry per correction.
	d.seed("big", math.MaxInt32, now.Add(-time.Minute), now)
	if n := d.count("big", now); n != maxSeedCorrections {
		t.Fatalf("count = %d, want %d", n, maxSeedCorrections)
	}
}
