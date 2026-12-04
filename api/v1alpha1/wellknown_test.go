package v1alpha1

import (
	"strings"
	"testing"
)

func TestKeysUseTheAPIGroupPrefix(t *testing.T) {
	keys := []string{
		LabelOwner, LabelAdoptable, LabelProtected,
		AnnotationAppliedBy, AnnotationConsents, AnnotationPlanHash,
		AnnotationAdopt, AnnotationAccepted, AnnotationPromotion,
		AnnotationAllowProtected, AnnotationAllowDelete,
	}
	for _, k := range keys {
		if !strings.HasPrefix(k, "policy.nomothetes.io/") {
			t.Errorf("key %q does not start with policy.nomothetes.io/", k)
		}
	}
	if LabelManagedBy != "app.kubernetes.io/managed-by" || LabelManagedByValue != "nomothetes" {
		t.Errorf("managed-by label = %s=%s", LabelManagedBy, LabelManagedByValue)
	}
}

func TestOwnerValue(t *testing.T) {
	cases := []struct {
		ns, name, want string
	}{
		{"shop", "api-ingress", "shop.api-ingress"},
		{"", "deny-world", "deny-world"},
	}
	for _, c := range cases {
		if got := OwnerValue(c.ns, c.name); got != c.want {
			t.Errorf("OwnerValue(%q,%q) = %q, want %q", c.ns, c.name, got, c.want)
		}
	}
}

func TestOwnerValueFits(t *testing.T) {
	if !OwnerValueFits("shop", "api-ingress") {
		t.Error("short owner value should fit")
	}
	ns := strings.Repeat("n", 31)
	name := strings.Repeat("m", 31) // 31 + 1 + 31 = 63
	if !OwnerValueFits(ns, name) {
		t.Error("63-character owner value should fit")
	}
	if OwnerValueFits(ns, name+"x") {
		t.Error("64-character owner value must not fit")
	}
}

func TestParseOwnerValue(t *testing.T) {
	ns, name, ok := ParseOwnerValue("shop.api-ingress")
	if !ok || ns != "shop" || name != "api-ingress" {
		t.Fatalf("ParseOwnerValue = %q %q %v", ns, name, ok)
	}
	ns, name, ok = ParseOwnerValue("deny-world")
	if !ok || ns != "" || name != "deny-world" {
		t.Fatalf("cluster ParseOwnerValue = %q %q %v", ns, name, ok)
	}
	for _, bad := range []string{"", "a.b.c", ".x", "x.", "UPPER.case"} {
		if _, _, ok := ParseOwnerValue(bad); ok {
			t.Errorf("ParseOwnerValue(%q) should fail", bad)
		}
	}
}

func TestOperatorUsername(t *testing.T) {
	want := "system:serviceaccount:nomothetes-system:nomothetes-operator"
	if OperatorUsername != want {
		t.Fatalf("OperatorUsername = %q, want %q", OperatorUsername, want)
	}
}
