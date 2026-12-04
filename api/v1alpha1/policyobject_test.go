package v1alpha1

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func TestPolicyObjectAccessors(t *testing.T) {
	mp := &ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop"}}
	cmp := &ClusterManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny-world"}}

	objs := []PolicyObject{mp, cmp}
	objs[0].PolicySpec().Suspend = true
	if !mp.Spec.Suspend {
		t.Fatal("PolicySpec must return a pointer into the object")
	}
	objs[1].PolicyStatus().ObservedGeneration = 3
	if cmp.Status.ObservedGeneration != 3 {
		t.Fatal("PolicyStatus must return a pointer into the object")
	}
	if objs[0].ClusterScoped() || !objs[1].ClusterScoped() {
		t.Fatal("ClusterScoped is wrong")
	}
	if got := OwnerValueOf(objs[0]); got != "shop.api" {
		t.Fatalf("OwnerValueOf(mp) = %q", got)
	}
	if got := OwnerValueOf(objs[1]); got != "deny-world" {
		t.Fatalf("OwnerValueOf(cmp) = %q", got)
	}
	if objs[0].PolicyKind() != KindManagedPolicy || objs[1].PolicyKind() != KindClusterManagedPolicy {
		t.Fatal("PolicyKind is wrong")
	}
}

func TestNewPolicyObject(t *testing.T) {
	if _, ok := NewPolicyObject(KindManagedPolicy).(*ManagedPolicy); !ok {
		t.Fatal("NewPolicyObject(ManagedPolicy) has the wrong type")
	}
	if _, ok := NewPolicyObject(KindClusterManagedPolicy).(*ClusterManagedPolicy); !ok {
		t.Fatal("NewPolicyObject(ClusterManagedPolicy) has the wrong type")
	}
	if NewPolicyObject("Deployment") != nil {
		t.Fatal("NewPolicyObject must return nil for other kinds")
	}
}

func TestEmbeddedObjects(t *testing.T) {
	s := &ManagedPolicySpec{Candidate: &runtime.RawExtension{Raw: []byte(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},"spec":{}}`)}}
	r, err := s.ResourceObject()
	if err != nil || r != nil {
		t.Fatalf("absent resource = %v, %v", r, err)
	}
	c, err := s.CandidateObject()
	if err != nil || c.GetKind() != "CiliumNetworkPolicy" || c.GetName() != "api" {
		t.Fatalf("candidate = %v, %v", c, err)
	}
	s.Resource = &runtime.RawExtension{Raw: []byte(`{"spec":{}}`)}
	if _, err := s.ResourceObject(); err == nil {
		t.Fatal("an embedded object without kind must be an error")
	}
}
