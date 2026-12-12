package selector

import (
	"slices"
	"strings"
	"testing"
)

func reqStrings(es endpointSelector) []string {
	var out []string
	for _, r := range es.requirements() {
		out = append(out, r.String())
	}
	return out
}

func TestParseSelectorNormalisesAndSorts(t *testing.T) {
	raw := map[string]any{
		"matchLabels": map[string]any{"app": "api", "k8s:tier": "web"},
		"matchExpressions": []any{
			map[string]any{"key": "env", "operator": "In", "values": []any{"prod", "dev", "prod"}},
			map[string]any{"key": "reserved:init", "operator": "DoesNotExist"},
		},
	}
	es, err := parseSelector(raw, sourceAny)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"any:app In [api]", "any:env In [dev,prod]", "k8s:tier In [web]", "reserved:init DoesNotExist"}
	if got := reqStrings(es); !slices.Equal(got, want) {
		t.Fatalf("requirements = %q, want %q", got, want)
	}
	np, err := parseSelector(map[string]any{"matchLabels": map[string]any{"app": "api"}}, sourceK8s)
	if err != nil || !slices.Equal(reqStrings(np), []string{"k8s:app In [api]"}) {
		t.Fatalf("NetworkPolicy source: %q, %v", reqStrings(np), err)
	}
}

func TestParseSelectorEmptySelectsEverything(t *testing.T) {
	for _, raw := range []map[string]any{nil, {}, {"matchLabels": nil}} {
		es, err := parseSelector(raw, sourceAny)
		if err != nil || len(es.requirements()) != 0 {
			t.Fatalf("parseSelector(%v) = %q, %v", raw, reqStrings(es), err)
		}
	}
}

func TestParseSelectorRejects(t *testing.T) {
	cases := map[string]map[string]any{
		"unknown field":    {"matchLabel": map[string]any{}},
		"non-string value": {"matchLabels": map[string]any{"app": int64(1)}},
		"bad key":          {"matchLabels": map[string]any{"app name": "x"}},
		"two sources":      {"matchLabels": map[string]any{"k8s:any:app": "x"}},
		"bad source":       {"matchLabels": map[string]any{"k-8s:app": "x"}}, // Cilium 1.20; 1.18 and 1.19 accept it (validKey)
		"bad value":        {"matchLabels": map[string]any{"app": "has space"}},
		"in without values": {"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "In"}}},
		"exists with values": {"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "Exists", "values": []any{"x"}}}},
		"unknown operator": {"matchExpressions": []any{
			map[string]any{"key": "app", "operator": "Gt", "values": []any{"1"}}}},
		"expression not a map": {"matchExpressions": []any{"app"}},
	}
	for name, raw := range cases {
		if _, err := parseSelector(raw, sourceAny); err == nil {
			t.Errorf("%s: parseSelector should fail", name)
		}
	}
}

func TestRequirementMatches(t *testing.T) {
	ls := parseLabels([]string{"k8s:app=api", "k8s:env=prod", "reserved:init"})
	cases := []struct {
		r    requirement
		want bool
	}{
		{requirement{key: "any:app", op: opIn, values: []string{"api"}}, true},
		{requirement{key: "k8s:app", op: opIn, values: []string{"api", "web"}}, true},
		{requirement{key: "reserved:app", op: opIn, values: []string{"api"}}, false},
		{requirement{key: "any:app", op: opNotIn, values: []string{"web"}}, true},
		{requirement{key: "any:app", op: opNotIn, values: []string{"api"}}, false},
		{requirement{key: "any:missing", op: opNotIn, values: []string{"x"}}, true},
		{requirement{key: "reserved:init", op: opExists}, true},
		{requirement{key: "k8s:init", op: opExists}, false},
		{requirement{key: "any:missing", op: opDoesNotExist}, true},
		{requirement{key: "any:env", op: opDoesNotExist}, false},
	}
	for _, c := range cases {
		if got := c.r.matches(ls); got != c.want {
			t.Errorf("%s matches = %v, want %v", c.r, got, c.want)
		}
	}
}

func TestInPlusDoesNotExistNeverMatches(t *testing.T) {
	// The probe's unsatisfiable selector (design §3): no label set meets both.
	reqs := []requirement{
		{key: "any:nmt-probe", op: opIn, values: []string{"x"}},
		{key: "any:nmt-probe", op: opDoesNotExist},
	}
	for _, labels := range [][]string{nil, {"k8s:nmt-probe=x"}, {"k8s:nmt-probe=y"}, {"reserved:nmt-probe"}} {
		if matchAll(reqs, parseLabels(labels)) {
			t.Fatalf("matched %v", labels)
		}
	}
}

func TestRequirementString(t *testing.T) {
	r := requirement{key: "k8s:io.kubernetes.pod.namespace", op: opExists}
	if r.String() != "k8s:io.kubernetes.pod.namespace Exists" {
		t.Fatal(r.String())
	}
	if !strings.HasSuffix(requirement{key: "any:a", op: opNotIn, values: []string{"x", "y"}}.String(), "NotIn [x,y]") {
		t.Fatal("NotIn form is wrong")
	}
}
