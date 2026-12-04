package controller

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/render"
)

func adoptRef(t *testing.T, uid string) string {
	t.Helper()
	s, err := v1alpha1.AdoptRef{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy", Namespace: "shop", Name: "api", UID: uid}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestOwnershipOf(t *testing.T) {
	mp := func(adopt string) *v1alpha1.ManagedPolicy {
		m := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", UID: "mp-uid"}}
		if adopt != "" {
			m.Annotations = map[string]string{v1alpha1.AnnotationAdopt: adopt}
		}
		return m
	}
	live := func(adoptable, controller string) *unstructured.Unstructured {
		u := cnpObj(map[string]any{})
		u.SetUID("cnp-uid")
		if adoptable != "" {
			u.SetLabels(map[string]string{v1alpha1.LabelAdoptable: adoptable})
		}
		if controller != "" {
			u.SetOwnerReferences([]metav1.OwnerReference{{
				APIVersion: v1alpha1.GroupVersion.String(), Kind: v1alpha1.KindManagedPolicy,
				Name: "x", UID: types.UID(controller), Controller: ptr.To(true),
			}})
		}
		return u
	}
	cases := []struct {
		name string
		p    *v1alpha1.ManagedPolicy
		role v1alpha1.ChildRole
		live *unstructured.Unstructured
		want ownership
		why  string
	}{
		{"owned", mp(""), v1alpha1.RolePrimary, live("", "mp-uid"), owned, ""},
		{"another controller", mp(adoptRef(t, "cnp-uid")), v1alpha1.RolePrimary, live("shop.api", "other-uid"), conflict, "another owner"},
		{"no annotation", mp(""), v1alpha1.RolePrimary, live("shop.api", ""), conflict, v1alpha1.AnnotationAdopt},
		{"malformed annotation", mp("{"), v1alpha1.RolePrimary, live("shop.api", ""), conflict, "malformed"},
		{"annotation names another uid", mp(adoptRef(t, "other")), v1alpha1.RolePrimary, live("shop.api", ""), conflict, "uid must match"},
		{"no adoptable label", mp(adoptRef(t, "cnp-uid")), v1alpha1.RolePrimary, live("", ""), conflict, v1alpha1.LabelAdoptable},
		{"label names another owner", mp(adoptRef(t, "cnp-uid")), v1alpha1.RolePrimary, live("shop.other", ""), conflict, v1alpha1.LabelAdoptable},
		{"candidate is never adopted", mp(adoptRef(t, "cnp-uid")), v1alpha1.RoleCandidate, live("shop.api", ""), conflict, "only the primary"},
		{"adoptable", mp(adoptRef(t, "cnp-uid")), v1alpha1.RolePrimary, live("shop.api", ""), adoptable, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, why := ownershipOf(c.p, c.role, c.live)
			if got != c.want || !strings.Contains(why, c.why) {
				t.Fatalf("ownershipOf = %d %q, want %d containing %q", got, why, c.want, c.why)
			}
		})
	}
}

func TestDesiredBody(t *testing.T) {
	owner := render.Owner{Kind: v1alpha1.KindManagedPolicy, Namespace: "shop", Name: "api", UID: "mp-uid"}
	live := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}})
	live.Object["specs"] = []any{map[string]any{}}
	live.Object["status"] = map[string]any{"conditions": []any{}}
	live.SetLabels(map[string]string{"team": "payments", v1alpha1.LabelAdoptable: "shop.api"})
	live.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "keep", UID: "cm-uid"}})
	want := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}})
	want.SetLabels(map[string]string{
		v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue, v1alpha1.LabelOwner: "shop.api", v1alpha1.LabelProtected: "true",
	})

	plain := desiredBody(live, want, false, owner)
	if plain.GetResourceVersion() != "7" || plain.GetLabels()[v1alpha1.LabelAdoptable] != "shop.api" {
		t.Fatal("without adoption the live metadata is kept as it is, resourceVersion included")
	}
	if _, ok := plain.Object["status"]; ok {
		t.Fatal("status is never sent")
	}
	if _, ok := plain.Object["specs"]; ok {
		t.Fatal("specs the rendered child does not have must be removed")
	}
	if !sameContent(plain, want) {
		t.Fatal("the body carries the rendered spec")
	}

	adopted := desiredBody(live, want, true, owner)
	labels := adopted.GetLabels()
	if labels[v1alpha1.LabelManagedBy] != v1alpha1.LabelManagedByValue || labels[v1alpha1.LabelOwner] != "shop.api" ||
		labels[v1alpha1.LabelProtected] != "true" || labels["team"] != "payments" {
		t.Fatalf("adopted labels = %v", labels)
	}
	if _, ok := labels[v1alpha1.LabelAdoptable]; ok {
		t.Fatal("adoption removes the adoptable label")
	}
	refs := adopted.GetOwnerReferences()
	if len(refs) != 2 || refs[0].UID != "cm-uid" || metav1.GetControllerOf(adopted).UID != "mp-uid" {
		t.Fatalf("adopted ownerReferences = %+v", refs)
	}
	if live.GetLabels()[v1alpha1.LabelAdoptable] != "shop.api" {
		t.Fatal("desiredBody must not modify the live object")
	}
}
