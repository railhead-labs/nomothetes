package classify

import (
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
