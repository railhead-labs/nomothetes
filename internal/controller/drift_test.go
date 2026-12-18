package controller

import (
	"math"
	"slices"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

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

// Status is a subresource of the CNP and CCNP CRDs, and the Cilium operator
// writes Valid through it: such an entry never names a drift editor. Names
// are cleaned before they are compared, so an invisible suffix cannot pass
// the operator off as an editor and an all-invisible name is dropped.
func TestFieldManagersSkipsSubresourcesAndCleansFirst(t *testing.T) {
	u := cnpObj(map[string]any{})
	u.SetManagedFields([]metav1.ManagedFieldsEntry{
		{Manager: "cilium-operator-generic", Subresource: "status"},
		{Manager: v1alpha1.FieldManagerOperator + "\U0000200B"},
		{Manager: "\U0000200B\U0000202E"},
		{Manager: "kubectl-edit\U0000202E"},
	})
	if got := fieldManagers(u); !slices.Equal(got, []string{"kubectl-edit"}) {
		t.Fatalf("fieldManagers = %q, want [kubectl-edit]", got)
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

// status.drift.detectedAt can lie in the future (clock skew, a hand edit).
// seed counts it as now: the corrections age out one window after now, and
// expiresIn stays within [0, window], even for a far-future value.
func TestDriftTrackerSeedFromTheFuture(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, at := range []time.Time{now.Add(10 * time.Hour), time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)} {
		d := newDriftTracker(time.Hour)
		d.seed("u", 3, at, now)
		if n := d.count("u", now); n != 3 {
			t.Fatalf("at %s: count = %d, want 3", at, n)
		}
		if got := d.expiresIn("u", now); got < 0 || got > time.Hour {
			t.Fatalf("at %s: expiresIn = %v, want within [0, 1h]", at, got)
		}
		if n := d.count("u", now.Add(time.Hour-time.Second)); n != 3 {
			t.Fatalf("at %s: count just inside the window = %d, want 3", at, n)
		}
		if n := d.count("u", now.Add(time.Hour)); n != 0 {
			t.Fatalf("at %s: count one window after now = %d, want 0", at, n)
		}
	}
}

// The tracker is keyed by uid, but a deleted policy reaches Reconcile as
// NotFound with only its name. bind remembers which uid a name stands for, so
// release (on NotFound) and a new uid behind the same name (deleted and
// re-created between two passes) drop the old entry. A uid the tracker has
// seen is still never re-seeded while it lives.
func TestDriftTrackerReleasesByName(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	key := types.NamespacedName{Namespace: "shop", Name: "api"}
	d := newDriftTracker(time.Hour)

	d.bind(key, "u1")
	d.add("u1", now)
	d.seed("u1", 9, now, now)
	if n := d.count("u1", now); n != 1 {
		t.Fatalf("a seen uid must not be re-seeded: count = %d, want 1", n)
	}

	// Re-created under the same name: the old uid's entry goes, the new uid
	// starts clean and can be seeded from its own status.
	d.bind(key, "u2")
	if _, ok := d.byUID["u1"]; ok {
		t.Fatal("the old uid's entry must be dropped when the name names a new uid")
	}
	d.seed("u2", 2, now.Add(-time.Minute), now)
	if n := d.count("u2", now); n != 2 {
		t.Fatalf("the new uid: count = %d, want 2 (seeded)", n)
	}
	d.bind(key, "u2") // the same uid again changes nothing
	if n := d.count("u2", now); n != 2 {
		t.Fatalf("rebinding the same uid: count = %d, want 2", n)
	}

	// Deleted: nothing is left.
	d.release(key)
	if len(d.byUID) != 0 || len(d.uidOf) != 0 {
		t.Fatalf("after release: byUID = %v, uidOf = %v, want both empty", d.byUID, d.uidOf)
	}
	d.release(key) // releasing an unknown name is harmless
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
