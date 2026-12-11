package admission

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

func mpIn(ns string, ann map[string]string) *v1alpha1.ManagedPolicy {
	return &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: ns, Annotations: ann}}
}

func cmpWith(ann map[string]string) *v1alpha1.ClusterManagedPolicy {
	return &v1alpha1.ClusterManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "p", Annotations: ann}}
}

func renderedCCNP(rules ...map[string]any) *render.Result {
	obj := map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumClusterwideNetworkPolicy", "metadata": map[string]any{"name": "p"}}
	if len(rules) == 1 {
		obj["spec"] = rules[0]
	} else {
		specs := make([]any, len(rules))
		for i, r := range rules {
			specs[i] = r
		}
		obj["specs"] = specs
	}
	return &render.Result{Primary: &render.Child{Role: v1alpha1.RolePrimary, Object: &unstructured.Unstructured{Object: obj}}}
}

func selector(sel map[string]any) map[string]any {
	return map[string]any{"endpointSelector": sel, "ingress": []any{map[string]any{}}}
}

func nsLabels(ns string) map[string]any {
	return map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": ns}}
}

func expr(key, op string, values ...string) map[string]any {
	vs := make([]any, len(values))
	for i, v := range values {
		vs[i] = v
	}
	return map[string]any{"matchExpressions": []any{map[string]any{"key": key, "operator": op, "values": vs}}}
}

var allow = map[string]string{v1alpha1.AnnotationAllowProtected: "true"}

func TestCheckProtectedManagedPolicy(t *testing.T) {
	cfg := opconfig.Default()
	cases := []struct {
		name string
		p    v1alpha1.PolicyObject
		want ProtectedDecision
	}{
		{"ordinary namespace", mpIn("shop", nil), ProtectedDecision{Protected: false, Allowed: true}},
		{"kube-system", mpIn("kube-system", nil), ProtectedDecision{Protected: true, Allowed: false, Message: msgNamespaceProtected}},
		{"operator namespace", mpIn("nomothetes-system", nil), ProtectedDecision{Protected: true, Allowed: false, Message: msgNamespaceProtected}},
		{"override", mpIn("kube-system", allow), ProtectedDecision{Protected: true, Allowed: true, Message: msgOverridden}},
		{"override must be true", mpIn("kube-system", map[string]string{v1alpha1.AnnotationAllowProtected: "yes"}), ProtectedDecision{Protected: true, Allowed: false, Message: msgNamespaceProtected}},
	}
	for _, c := range cases {
		if got := CheckProtected(c.p, nil, cfg); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestCheckProtectedCiliumNamespaceIsAlwaysProtected(t *testing.T) {
	cfg := opconfig.Default()
	cfg.Cilium.Namespace = "cilium"
	if !CheckProtected(mpIn("cilium", nil), nil, cfg).Protected {
		t.Fatal("the Cilium namespace must be protected")
	}
}

func TestCheckProtectedClusterManagedPolicy(t *testing.T) {
	cfg := opconfig.Default() // protected: kube-system, nomothetes-system
	const key = "k8s:io.kubernetes.pod.namespace"
	cases := []struct {
		name      string
		rendered  *render.Result
		protected bool
	}{
		{"nil rendered", nil, true},
		{"no children", &render.Result{}, true},
		{"empty selector", renderedCCNP(selector(map[string]any{})), true},
		{"other label only", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"app": "web"}})), true},
		{"pinned to shop", renderedCCNP(selector(nsLabels("shop"))), false},
		{"pinned to kube-system", renderedCCNP(selector(nsLabels("kube-system"))), true},
		{"unprefixed key", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"io.kubernetes.pod.namespace": "shop"}})), false},
		// Cilium rewrites each matchLabels key with GetExtendedKeyFrom into one
		// map, so keys that collapse to the same extended key leave a single
		// requirement whose value depends on map order.
		{"unprefixed and any: collide", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"io.kubernetes.pod.namespace": "shop", "any:io.kubernetes.pod.namespace": "kube-system"}})), true},
		{"unprefixed and any: collide, swapped", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"io.kubernetes.pod.namespace": "kube-system", "any:io.kubernetes.pod.namespace": "shop"}})), true},
		{"k8s: and k8s:key=value collide", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"k8s:io.kubernetes.pod.namespace": "shop", "k8s:io.kubernetes.pod.namespace=x": "kube-system"}})), true},
		{"colliding keys all unprotected", renderedCCNP(selector(map[string]any{"matchLabels": map[string]any{"io.kubernetes.pod.namespace": "shop", "any:io.kubernetes.pod.namespace": "web"}})), false},
		{"In without protected", renderedCCNP(selector(expr(key, "In", "shop", "web"))), false},
		{"In with protected", renderedCCNP(selector(expr(key, "In", "shop", "kube-system"))), true},
		{"NotIn every protected", renderedCCNP(selector(expr(key, "NotIn", "kube-system", "nomothetes-system"))), false},
		{"NotIn some protected", renderedCCNP(selector(expr(key, "NotIn", "kube-system"))), true},
		{"Exists", renderedCCNP(selector(expr(key, "Exists"))), true},
		{"nodeSelector", renderedCCNP(map[string]any{"nodeSelector": map[string]any{}, "ingress": []any{map[string]any{}}}), true},
		{"specs all safe", renderedCCNP(selector(nsLabels("shop")), selector(nsLabels("web"))), false},
		{"specs one unsafe", renderedCCNP(selector(nsLabels("shop")), selector(map[string]any{})), true},
	}
	for _, c := range cases {
		got := CheckProtected(cmpWith(nil), c.rendered, cfg)
		if got.Protected != c.protected || got.Allowed == c.protected {
			t.Errorf("%s: got %+v, want protected=%v", c.name, got, c.protected)
		}
		if c.protected && got.Message != msgSelectorProtected {
			t.Errorf("%s: message = %q", c.name, got.Message)
		}
	}
	if got := CheckProtected(cmpWith(allow), renderedCCNP(selector(map[string]any{})), cfg); !got.Protected || !got.Allowed {
		t.Fatalf("override on a CMP: %+v", got)
	}
}
