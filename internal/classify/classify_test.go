package classify

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/render"
)

// cnp returns an embedded CiliumNetworkPolicy with the given spec YAML.
func cnp(t *testing.T, specYAML string) *runtime.RawExtension {
	t.Helper()
	var spec any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": "api"}, "spec": spec,
	}
	b, err := yaml.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	j, err := yaml.YAMLToJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	return &runtime.RawExtension{Raw: j}
}

func raw(s string) *runtime.RawExtension { return &runtime.RawExtension{Raw: []byte(s)} }

func spec(resource, candidate *runtime.RawExtension) *v1alpha1.ManagedPolicySpec {
	return &v1alpha1.ManagedPolicySpec{Resource: resource, Candidate: candidate}
}

func labels(t *testing.T, in Input) []Label {
	t.Helper()
	r, err := Classify(in)
	if err != nil {
		t.Fatalf("Classify: %v", err)
	}
	for _, l := range r.Labels {
		if r.Reasons[l] == "" {
			t.Errorf("label %s has no reason", l)
		}
	}
	if !slices.IsSorted(r.Labels) {
		t.Errorf("labels not sorted: %v", r.Labels)
	}
	return r.Labels
}

func expect(t *testing.T, name string, got []Label, want ...Label) {
	t.Helper()
	if want == nil {
		want = []Label{}
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s: labels = %v, want %v", name, got, want)
	}
}

const base = `
endpointSelector: {matchLabels: {app: api}}
ingress:
- fromEndpoints: [{matchLabels: {app: web}}]
  toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func TestClassifyRejectsEmptyInput(t *testing.T) {
	if _, err := Classify(Input{}); err == nil {
		t.Fatal("Old and New both nil must be an error")
	}
}

func TestFirstPolicyAndRemoval(t *testing.T) {
	expect(t, "new resource", labels(t, Input{New: spec(cnp(t, base), nil)}), FirstPolicy)
	expect(t, "promotion of a candidate", labels(t, Input{Old: spec(nil, cnp(t, base)), New: spec(cnp(t, base), nil)}), FirstPolicy)
	expect(t, "resource removed", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(nil, cnp(t, base))}), Removal)
	expect(t, "policy deleted", labels(t, Input{Old: spec(cnp(t, base), nil)}), Removal)
}

func TestCandidateOnlyChangesHaveNoLabels(t *testing.T) {
	expect(t, "new candidate-only policy", labels(t, Input{New: spec(nil, cnp(t, base))}))
	other := strings.Replace(base, "app: web", "app: other", 1)
	expect(t, "candidate edited", labels(t, Input{Old: spec(nil, cnp(t, base)), New: spec(nil, cnp(t, other))}))
	expect(t, "candidate added next to resource", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, base), cnp(t, other))}))
}

func TestFirstPolicyWithDenyOrL7(t *testing.T) {
	deny := base + "ingressDeny: [{fromEntities: [world]}]\n"
	expect(t, "deny", labels(t, Input{New: spec(cnp(t, deny), nil)}), DenyOrL7, FirstPolicy)
	l7 := strings.Replace(base, `toPorts: [{ports: [{port: "8080", protocol: TCP}]}]`,
		`toPorts: [{ports: [{port: "8080", protocol: TCP}], rules: {http: [{method: GET}]}}]`, 1)
	expect(t, "http", labels(t, Input{New: spec(cnp(t, l7), nil)}), DenyOrL7, FirstPolicy)
}

func TestRevertAndUnchanged(t *testing.T) {
	older := strings.Replace(base, "app: web", "app: old", 1)
	u, err := (&v1alpha1.ManagedPolicySpec{Resource: cnp(t, older)}).ResourceObject()
	if err != nil {
		t.Fatal(err)
	}
	h, err := render.EmbeddedHash(u)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "revert", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, older), nil), EarlierResourceHashes: []string{h}}), Revert)
	expect(t, "same resource", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, base), nil)}))
}

func TestUnparseableInputIsNarrowing(t *testing.T) {
	good := spec(cnp(t, base), nil)
	for name, bad := range map[string]*runtime.RawExtension{
		"not json":         raw(`{"apiVersion":`),
		"no kind":          raw(`{"apiVersion":"cilium.io/v2","spec":{}}`),
		"spec not object":  raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":[1]}`),
		"ingress not list": raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{},"ingress":{}}}`),
		"label not string": raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{"matchLabels":{"a":1}},"ingress":[{}]}}`),
		"unknown kind":     raw(`{"apiVersion":"apps/v1","kind":"Deployment","spec":{}}`),
	} {
		expect(t, name, labels(t, Input{Old: good, New: spec(bad, nil)}), Narrowing)
	}
}

// TestNullIsAbsent: no field of the Cilium policy schemas is nullable, so the
// API server prunes every null before validating and Cilium never sees one.
// The parser reads a null as absent, so a first policy that carries one keeps
// FirstPolicy (measured evidence) instead of Narrowing (a consent clears it).
func TestNullIsAbsent(t *testing.T) {
	sel := "matchLabels: {app: api}"
	variants := map[string]*runtime.RawExtension{
		"matchExpressions null":   cnp(t, strings.Replace(base, sel, sel+", matchExpressions: null", 1)),
		"matchLabels null":        cnp(t, strings.Replace(base, sel, "matchLabels: null, matchExpressions: [{key: app, operator: In, values: [api]}]", 1)),
		"label value null":        cnp(t, strings.Replace(base, sel, "matchLabels: {app: api, tier: null}", 1)),
		"enableDefaultDeny null":  cnp(t, base+"enableDefaultDeny: null\n"),
		"default-deny sides null": cnp(t, base+"enableDefaultDeny: {ingress: null, egress: null}\n"),
		"spec null":               moveSpec(t, cnp(t, base), true),
		"specs null":              moveSpec(t, cnp(t, base), false),
	}
	want := rulesOf(t, cnp(t, base))
	for name, r := range variants {
		expect(t, name, labels(t, Input{New: spec(r, nil)}), FirstPolicy)
		if got := rulesOf(t, r); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: rules = %+v, want the rules of base %+v", name, got, want)
		}
	}
}

// TestUnparseableFirstPolicyKeepsFirstPolicy: a first policy the parser cannot
// read keeps FirstPolicy and DenyOrL7, as a kind change does.
func TestUnparseableFirstPolicyKeepsFirstPolicy(t *testing.T) {
	bad := raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{},"ingress":{}}}`)
	expect(t, "unparseable first policy", labels(t, Input{New: spec(bad, nil)}), DenyOrL7, FirstPolicy, Narrowing)
}

// moveSpec returns r with its spec moved into a one-entry specs list. When
// nullSpec is true it also sets spec to null; otherwise it keeps spec and
// sets specs to null instead.
func moveSpec(t *testing.T, r *runtime.RawExtension, nullSpec bool) *runtime.RawExtension {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(r.Raw, &obj); err != nil {
		t.Fatal(err)
	}
	if nullSpec {
		obj["specs"] = []any{obj["spec"]}
		obj["spec"] = nil
	} else {
		obj["specs"] = nil
	}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return &runtime.RawExtension{Raw: b}
}

func rulesOf(t *testing.T, r *runtime.RawExtension) []rule {
	t.Helper()
	u, err := (&v1alpha1.ManagedPolicySpec{Resource: r}).ResourceObject()
	if err != nil {
		t.Fatal(err)
	}
	rules, err := parseRules(u)
	if err != nil {
		t.Fatalf("parseRules: %v", err)
	}
	return rules
}

func TestKindChange(t *testing.T) {
	ccnp := raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","spec":{"endpointSelector":{},"ingress":[{}]}}`)
	expect(t, "kind change", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(ccnp, nil)}), FirstPolicy, Narrowing)
}

func TestRoutesAndTetragon(t *testing.T) {
	route := raw(`{"apiVersion":"gateway.networking.k8s.io/v1","kind":"HTTPRoute","spec":{"hostnames":["a.example"]}}`)
	expect(t, "route", labels(t, Input{New: spec(route, nil)}), Route)
	enforce := raw(`{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicy","spec":{"kprobes":[{"call":"x","selectors":[{"matchActions":[{"action":"Sigkill"}]}]}]}}`)
	observe := raw(`{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicy","spec":{"kprobes":[{"call":"x","selectors":[{"matchActions":[{"action":"Post"}]}]}]}}`)
	expect(t, "enforcing tetragon", labels(t, Input{New: spec(enforce, nil)}), TetragonEnforce)
	expect(t, "observe-only tetragon", labels(t, Input{New: spec(observe, nil)}))
	expect(t, "enforcing to observe", labels(t, Input{Old: spec(enforce, nil), New: spec(observe, nil)}), TetragonEnforce)
}

// TestUnparseableResourceReason: a resource the parser cannot read is treated
// as holding deny or L7 rules, and the reason says that it could not be
// parsed, in the first-policy and the kind-change branch alike.
func TestUnparseableResourceReason(t *testing.T) {
	badCNP := raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{},"ingress":{}}}`)
	badCCNP := raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","spec":{"endpointSelector":{},"ingress":{}}}`)
	deny := base + "ingressDeny: [{fromEntities: [world]}]\n"
	cases := []struct {
		name   string
		in     Input
		reason string
	}{
		{"unparseable first policy", Input{New: spec(badCNP, nil)}, reasonDenyOrL7Unparseable},
		{"kind change to an unparseable resource", Input{Old: spec(cnp(t, base), nil), New: spec(badCCNP, nil)}, reasonDenyOrL7Unparseable},
		{"first policy with deny", Input{New: spec(cnp(t, deny), nil)}, reasonDenyOrL7First},
	}
	for _, c := range cases {
		r, err := Classify(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := r.Reasons[DenyOrL7]; got != c.reason {
			t.Errorf("%s: DenyOrL7 reason = %q, want %q", c.name, got, c.reason)
		}
	}
	expect(t, "kind change to an unparseable resource", labels(t, cases[1].in), DenyOrL7, FirstPolicy, Narrowing)
}
