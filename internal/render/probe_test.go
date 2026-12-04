package render

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

func renderPrimary(t *testing.T, owner Owner, resource string) *Child {
	t.Helper()
	r, err := Render(owner, spec(resource, ""), Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r.Primary
}

func TestProbeKeepsRulesAndMetadata(t *testing.T) {
	primary := renderPrimary(t, mpOwner, cnpL4)
	probe, err := Probe(primary)
	if err != nil {
		t.Fatal(err)
	}
	if probe.Role != v1alpha1.RoleProbe || probe.Object.GetName() != "api-nmt-probe" || probe.Object.GetNamespace() != "shop" {
		t.Fatalf("probe = %s %s/%s", probe.Role, probe.Object.GetNamespace(), probe.Object.GetName())
	}
	if !equalJSON(t, probe.Object.GetLabels(), primary.Object.GetLabels()) ||
		!equalJSON(t, probe.Object.GetOwnerReferences(), primary.Object.GetOwnerReferences()) {
		t.Fatal("the probe must keep the primary's labels and ownerReferences")
	}
	ingress, _, _ := unstructured.NestedSlice(probe.Object.Object, "spec", "ingress")
	want, _, _ := unstructured.NestedSlice(primary.Object.Object, "spec", "ingress")
	if len(want) != 1 || !equalJSON(t, ingress, want) {
		t.Fatal("the probe must keep the rules")
	}
	if h, _ := ContentHash(probe.Object); probe.RenderedHash != h {
		t.Fatal("RenderedHash must be ContentHash")
	}
	if primary.Object.GetName() != "api" {
		t.Fatal("Probe changed the primary")
	}
	sel := primary.Object.Object["spec"].(map[string]any)["endpointSelector"].(map[string]any)
	if _, ok := sel["matchExpressions"]; ok {
		t.Fatal("Probe changed the primary's selector")
	}
}

func TestProbeSelectorsAppendTheUnsatisfiablePair(t *testing.T) {
	resource := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","specs":[
		{"endpointSelector":{"matchLabels":{"app":"api"},"matchExpressions":[{"key":"tier","operator":"In","values":["web"]}]},"ingress":[{}]},
		{"endpointSelector":{},"egress":[{}]}]}`
	probe, err := Probe(renderPrimary(t, mpOwner, resource))
	if err != nil {
		t.Fatal(err)
	}
	pair := []any{
		map[string]any{"key": ProbeSelectorKey, "operator": "In", "values": []any{ProbeSelectorValue}},
		map[string]any{"key": ProbeSelectorKey, "operator": "DoesNotExist"},
	}
	specs := probe.Object.Object["specs"].([]any)
	first := specs[0].(map[string]any)["endpointSelector"].(map[string]any)
	if !equalJSON(t, first["matchLabels"], map[string]any{"app": "api"}) {
		t.Fatal("matchLabels must stay")
	}
	wantFirst := append([]any{map[string]any{"key": "tier", "operator": "In", "values": []any{"web"}}}, pair...)
	if !equalJSON(t, first["matchExpressions"], wantFirst) {
		t.Fatalf("first selector = %v", first)
	}
	second := specs[1].(map[string]any)["endpointSelector"].(map[string]any)
	if !equalJSON(t, second["matchExpressions"], pair) {
		t.Fatalf("second selector = %v", second)
	}
}

func TestProbeNodeSelectorStaysANodeSelector(t *testing.T) {
	host := `{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","spec":{"nodeSelector":{"matchLabels":{"role":"worker"}},"ingress":[{"fromEntities":["cluster"]}]}}`
	probe, err := Probe(renderPrimary(t, cmpOwner, host))
	if err != nil {
		t.Fatal(err)
	}
	s := probe.Object.Object["spec"].(map[string]any)
	if _, ok := s["endpointSelector"]; ok {
		t.Fatal("a nodeSelector probe must not gain an endpointSelector")
	}
	ns := s["nodeSelector"].(map[string]any)
	if len(ns["matchExpressions"].([]any)) != 2 || probe.Object.GetName() != "deny-world-nmt-probe" {
		t.Fatalf("probe = %v", probe.Object.Object)
	}
}

// The appended pair selects nothing, whatever else the selector says. This
// uses Kubernetes label-selector semantics, which match Cilium's for these
// operators (verified for Cilium 1.18 to 1.20); M0.09 proves it on a cluster.
func TestProbePairMatchesNoLabelSet(t *testing.T) {
	sel, err := metav1.LabelSelectorAsSelector(&metav1.LabelSelector{
		MatchLabels: map[string]string{"app": "api"},
		MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: ProbeSelectorKey, Operator: metav1.LabelSelectorOpIn, Values: []string{ProbeSelectorValue}},
			{Key: ProbeSelectorKey, Operator: metav1.LabelSelectorOpDoesNotExist},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []labels.Set{
		{"app": "api"},
		{"app": "api", ProbeSelectorKey: ProbeSelectorValue},
		{"app": "api", ProbeSelectorKey: "other"},
		{},
	} {
		if sel.Matches(set) {
			t.Errorf("the probe selector matched %v", set)
		}
	}
}

func TestProbeRefusals(t *testing.T) {
	primary := renderPrimary(t, mpOwner, cnpL4)
	cand := *primary
	cand.Role = v1alpha1.RoleCandidate
	route := *primary
	route.Object = primary.Object.DeepCopy()
	route.Object.SetAPIVersion("gateway.networking.k8s.io/v1")
	route.Object.SetKind("HTTPRoute")
	badSel := *primary
	badSel.Object = primary.Object.DeepCopy()
	badSel.Object.Object["spec"].(map[string]any)["endpointSelector"] = map[string]any{"matchExpressions": "x"}
	for name, c := range map[string]*Child{"nil": nil, "no object": {Role: v1alpha1.RolePrimary}, "candidate": &cand, "route": &route, "bad selector": &badSel} {
		if _, err := Probe(c); err == nil {
			t.Errorf("%s: Probe must fail", name)
		}
	}
}

// Render refuses both inputs below (T4), so a rendered primary never reaches
// them. Probe takes any Child, so it checks again: a rule without a selector
// cannot be made to select nothing. Its errors carry MP paths, because the
// operator writes them into status.
func TestProbeInvalidSpecPaths(t *testing.T) {
	primary := renderPrimary(t, mpOwner, cnpL4)
	noSel := *primary
	noSel.Object = primary.Object.DeepCopy()
	delete(noSel.Object.Object["spec"].(map[string]any), "endpointSelector")
	_, err := Probe(&noSel)
	var ise *InvalidSpecError
	if !errors.As(err, &ise) || ise.Path != "spec.resource.spec" {
		t.Fatalf("rule without a selector: Probe = %v, want InvalidSpec at spec.resource.spec", err)
	}
	bad := *primary
	bad.Object = primary.Object.DeepCopy()
	bad.Object.Object["spec"].(map[string]any)["endpointSelector"] = map[string]any{"matchExpressions": "x"}
	if _, err := Probe(&bad); !errors.As(err, &ise) || ise.Path != "spec.resource.spec.endpointSelector.matchExpressions" {
		t.Fatalf("bad matchExpressions: Probe = %v", err)
	}
}

func TestProbeNameIsReserved(t *testing.T) {
	probe, err := Probe(renderPrimary(t, mpOwner, cnpL4))
	if err != nil {
		t.Fatal(err)
	}
	if !IsReservedName(probe.Object.GetName()) || !strings.HasSuffix(probe.Object.GetName(), ProbeSuffix) {
		t.Fatalf("probe name %q", probe.Object.GetName())
	}
}

func equalJSON(t *testing.T, a, b any) bool {
	t.Helper()
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(ja) == string(jb)
}
