package kinds

import "testing"

func TestLookupServedKinds(t *testing.T) {
	k, ok := Lookup("cilium.io/v2", "CiliumNetworkPolicy")
	if !ok || !k.Served || !k.Namespaced || k.Family != FamilyCiliumNamespaced || k.Resource != "ciliumnetworkpolicies" {
		t.Fatalf("CNP = %+v, %v", k, ok)
	}
	k, ok = Lookup("cilium.io/v2", "CiliumClusterwideNetworkPolicy")
	if !ok || !k.Served || k.Namespaced || k.Family != FamilyCiliumClusterwide {
		t.Fatalf("CCNP = %+v, %v", k, ok)
	}
}

func TestLookupUnservedAndUnknown(t *testing.T) {
	k, ok := Lookup("cilium.io/v1alpha1", "TracingPolicy")
	if !ok || k.Served || k.Milestone != "M4" {
		t.Fatalf("TracingPolicy = %+v, %v", k, ok)
	}
	if _, ok := Lookup("cilium.io/v2alpha1", "CiliumNetworkPolicy"); ok {
		t.Fatal("a wrong version must not match")
	}
	if _, ok := Lookup("apps/v1", "Deployment"); ok {
		t.Fatal("Deployment must not match")
	}
}

func TestByKind(t *testing.T) {
	k, ok := ByKind("HTTPRoute")
	if !ok || k.Family != FamilyGatewayRoutes || k.Milestone != "M3" {
		t.Fatalf("ByKind(HTTPRoute) = %+v, %v", k, ok)
	}
}

func TestAllHasEightInScopeKinds(t *testing.T) {
	if len(All) != 8 {
		t.Fatalf("len(All) = %d, want 8", len(All))
	}
	served := 0
	for _, k := range All {
		if k.Served {
			served++
		}
		if k.GVK().Kind != k.Kind || k.GVR().Resource != k.Resource {
			t.Errorf("%s: GVK/GVR mismatch", k.Kind)
		}
	}
	if served != 2 {
		t.Fatalf("served kinds = %d, want 2 in M0", served)
	}
}

func TestFamiliesAreKnown(t *testing.T) {
	for _, k := range All {
		if !k.Family.Valid() {
			t.Errorf("%s has unknown family %q", k.Kind, k.Family)
		}
	}
	if Family("other").Valid() {
		t.Error("unknown family must be invalid")
	}
}
