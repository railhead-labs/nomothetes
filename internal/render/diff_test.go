package render

import (
	"slices"
	"testing"
)

// liveCNP is a CNP as the API server returns it: the declared content plus
// server-set fields. mutate lets a test change it.
func liveCNP(mutate func(obj map[string]any)) map[string]any {
	obj := map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNetworkPolicy",
		"metadata": map[string]any{
			"name":              "allow-frontend",
			"namespace":         "default",
			"resourceVersion":   "12345",
			"uid":               "8f14e45f-ea9c-4b0e-9b1e-000000000000",
			"generation":        int64(3),
			"creationTimestamp": "2026-01-01T00:00:00Z",
			"managedFields":     []any{map[string]any{"manager": "nomothetes-operator"}},
			"ownerReferences":   []any{map[string]any{"kind": "ManagedPolicy", "name": "allow-frontend"}},
			"labels":            map[string]any{"app.kubernetes.io/managed-by": "nomothetes"},
		},
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
			"ingress": []any{map[string]any{
				"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"app": "frontend"}}},
				"toPorts": []any{map[string]any{
					"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}},
				}},
			}},
		},
		"status": map[string]any{"conditions": []any{map[string]any{"type": "Valid", "status": "True"}}},
	}
	if mutate != nil {
		mutate(obj)
	}
	return obj
}

// wantCNP is what the renderer declares for the same object.
func wantCNP() map[string]any {
	return map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNetworkPolicy",
		"metadata": map[string]any{
			"name":      "allow-frontend",
			"namespace": "default",
			"labels":    map[string]any{"app.kubernetes.io/managed-by": "nomothetes"},
		},
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
			"ingress": []any{map[string]any{
				"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"app": "frontend"}}},
				"toPorts": []any{map[string]any{
					"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}},
				}},
			}},
		},
	}
}

// The most important case: an untouched object must show no drift although the
// live copy carries resourceVersion, uid, generation, managedFields, status and
// more. A naive equality check would report drift on every reconcile.
func TestDiffPathsNoDriftDespiteServerFields(t *testing.T) {
	if got := DiffPaths(wantCNP(), liveCNP(nil)); len(got) != 0 {
		t.Fatalf("DiffPaths = %v, want none", got)
	}
}

// The operator compares {live.metadata, rendered.spec} from an earlier read
// with a newer live copy. Server-owned metadata in want must not count.
func TestDiffPathsIgnoresServerOwnedMetadataInWant(t *testing.T) {
	want := liveCNP(nil)
	md := want["metadata"].(map[string]any)
	md["resourceVersion"] = "1"
	md["generation"] = int64(1)
	md["uid"] = "older"
	md["ownerReferences"] = []any{}
	md["deletionTimestamp"] = "2026-01-02T00:00:00Z"
	md["annotations"] = map[string]any{"kubectl.kubernetes.io/last-applied-configuration": "{}"}
	live := liveCNP(func(obj map[string]any) {
		obj["metadata"].(map[string]any)["annotations"] = map[string]any{}
	})
	if got := DiffPaths(want, live); len(got) != 0 {
		t.Fatalf("DiffPaths = %v, want none", got)
	}
	md["labels"] = map[string]any{"app.kubernetes.io/managed-by": "someone-else"}
	if got := DiffPaths(want, live); !slices.Equal(got, []string{"metadata.labels.app.kubernetes.io/managed-by"}) {
		t.Fatalf("labels are compared: DiffPaths = %v", got)
	}
}

func TestDiffPathsReportsTheEditedPath(t *testing.T) {
	live := liveCNP(func(obj map[string]any) {
		obj["spec"].(map[string]any)["endpointSelector"] = map[string]any{"matchLabels": map[string]any{"app": "other"}}
	})
	got := DiffPaths(wantCNP(), live)
	if !slices.Equal(got, []string{"spec.endpointSelector.matchLabels.app"}) {
		t.Fatalf("DiffPaths = %v", got)
	}
}

func TestDiffPathsReportsARemovedRule(t *testing.T) {
	live := liveCNP(func(obj map[string]any) { delete(obj["spec"].(map[string]any), "ingress") })
	got := DiffPaths(wantCNP(), live)
	if !slices.Equal(got, []string{"spec.ingress"}) {
		t.Fatalf("DiffPaths = %v", got)
	}
}

func TestDiffPathsComparesSlicesWhole(t *testing.T) {
	live := liveCNP(func(obj map[string]any) {
		rule := obj["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)
		rule["toPorts"].([]any)[0].(map[string]any)["ports"].([]any)[0].(map[string]any)["port"] = "9090"
	})
	got := DiffPaths(wantCNP(), live)
	if !slices.Equal(got, []string{"spec.ingress"}) {
		t.Fatalf("DiffPaths = %v (a slice is reported at its own path)", got)
	}
}

func TestDiffPathsIsSortedAndIgnoresLastApplied(t *testing.T) {
	want := map[string]any{
		"spec": map[string]any{"b": "1", "a": "1"},
		"metadata": map[string]any{"annotations": map[string]any{
			"kubectl.kubernetes.io/last-applied-configuration": "{}",
		}},
	}
	live := map[string]any{"spec": map[string]any{}, "metadata": map[string]any{"annotations": map[string]any{}}}
	got := DiffPaths(want, live)
	if !slices.Equal(got, []string{"spec.a", "spec.b"}) {
		t.Fatalf("DiffPaths = %v", got)
	}
}

func TestDiffPathsSubsetSemantics(t *testing.T) {
	want := map[string]any{"spec": map[string]any{"a": "1"}}
	if got := DiffPaths(want, map[string]any{"spec": map[string]any{"a": "1", "serverDefaulted": "x"}}); len(got) != 0 {
		t.Errorf("extra live fields must be ignored, got %v", got)
	}
	if got := DiffPaths(want, map[string]any{"spec": map[string]any{}}); !slices.Equal(got, []string{"spec.a"}) {
		t.Errorf("a removed declared field is drift, got %v", got)
	}
	w := map[string]any{"status": map[string]any{"phase": "A"}}
	l := map[string]any{"status": map[string]any{"phase": "B"}}
	if got := DiffPaths(w, l); len(got) != 0 {
		t.Errorf("status must be ignored, got %v", got)
	}
}

// The ignore rules hold only at their own level. A field named "status",
// "uid" or "metadata" inside spec is policy content and is compared. M0.03
// relies on this when it reports drift.
func TestDiffPathsIgnoresOnlyServerOwnedLevels(t *testing.T) {
	want := map[string]any{"spec": map[string]any{
		"status": "a", "uid": "x", "metadata": map[string]any{"uid": "m"},
	}}
	live := map[string]any{"spec": map[string]any{
		"status": "b", "uid": "y", "metadata": map[string]any{"uid": "n"},
	}}
	got := DiffPaths(want, live)
	if !slices.Equal(got, []string{"spec.metadata.uid", "spec.status", "spec.uid"}) {
		t.Fatalf("DiffPaths = %v", got)
	}
}

// A declared map that is a scalar in live is reported at the map's own path.
func TestDiffPathsMapAgainstScalar(t *testing.T) {
	want := map[string]any{"spec": map[string]any{"a": "1"}}
	if got := DiffPaths(want, map[string]any{"spec": "flat"}); !slices.Equal(got, []string{"spec"}) {
		t.Fatalf("DiffPaths = %v", got)
	}
}

func TestEqualValues(t *testing.T) {
	cases := []struct {
		name       string
		want, live any
		equal      bool
	}{
		{"int64 vs float64", int64(8080), float64(8080), true},
		{"int vs int64", 8080, int64(8080), true},
		{"int64 vs int32", int64(80), int32(80), true},
		{"float32 vs int", float32(2), 2, true},
		{"different numbers", int64(8080), float64(9090), false},
		{"number vs string", int64(8080), "8080", false},
		{"strings", "a", "a", true},
		{"bools", true, false, false},
		{"nil vs nil", nil, nil, true},
		{"nil vs value", nil, "x", false},
		{"slices in order", []any{"a", int64(1)}, []any{"a", float64(1)}, true},
		{"slices of different length", []any{"a"}, []any{"a", "b"}, false},
		{"maps are subsets", map[string]any{"a": "1"}, map[string]any{"a": "1", "b": "2"}, true},
		{"map missing a key", map[string]any{"a": "1"}, map[string]any{"b": "2"}, false},
		{"maps inside slices are subsets", []any{map[string]any{"a": "1"}}, []any{map[string]any{"a": "1", "b": "2"}}, true},
		{"status inside a slice is compared", []any{map[string]any{"status": "x"}}, []any{map[string]any{"status": "y"}}, false},
		{"metadata inside a slice is compared", []any{map[string]any{"metadata": map[string]any{"uid": "a"}}}, []any{map[string]any{"metadata": map[string]any{"uid": "b"}}}, false},
		{"slice element missing a declared key", []any{map[string]any{"a": "1", "b": "2"}}, []any{map[string]any{"a": "1"}}, false},
		{"typed maps do not panic", map[string]string{"a": "1"}, map[string]string{"a": "1"}, true},
		{"map vs slice", map[string]any{}, []any{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := EqualValues(c.want, c.live); got != c.equal {
				t.Errorf("EqualValues(%v, %v) = %v, want %v", c.want, c.live, got, c.equal)
			}
		})
	}
}
