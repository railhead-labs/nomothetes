package bundles

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func obj(t *testing.T, y string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func paths(vs []Violation) string {
	var b strings.Builder
	for _, v := range vs {
		b.WriteString(v.Path + ": " + v.Detail + "\n")
	}
	return b.String()
}

const goodCNP = `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress:
  - fromEndpoints: [{matchLabels: {app: web}}]
    toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func TestValidCNPHasNoViolations(t *testing.T) {
	for _, m := range CiliumMinors {
		s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", m)
		if v := s.Validate(obj(t, goodCNP)); len(v) != 0 {
			t.Errorf("minor %d: %s", m, paths(v))
		}
	}
}

// A YAML key with no value is null. The API server drops a null for a field
// that is not nullable and has no default before it validates, so an empty
// key is no error.
func TestNullForNonNullableFieldIsDropped(t *testing.T) {
	emptyKeys := map[string]string{
		"trailing egress":      goodCNP + "  egress:\n",
		"matchLabels no value": strings.Replace(goodCNP, "endpointSelector: {matchLabels: {app: api}}", "endpointSelector:\n    matchLabels:", 1),
	}
	for name, y := range emptyKeys {
		for _, m := range CiliumMinors {
			s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", m)
			o := obj(t, y)
			if v := s.Validate(o); len(v) != 0 {
				t.Errorf("%s, minor %d: %s", name, m, paths(v))
			}
		}
	}
	o := obj(t, goodCNP+"  egress:\n")
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	s.Validate(o)
	if v, ok := o["spec"].(map[string]any)["egress"]; !ok || v != nil {
		t.Fatal("Validate must not modify its input")
	}
}

func TestUnknownFieldIsReported(t *testing.T) {
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	o := obj(t, strings.Replace(goodCNP, "endpointSelector", "endpointSelectr", 1))
	v := s.Validate(o)
	got := paths(v)
	if !strings.Contains(got, "spec.endpointSelectr: unknown field") {
		t.Fatalf("violations:\n%s", got)
	}
	if _, ok := o["spec"].(map[string]any)["endpointSelectr"]; !ok {
		t.Fatal("Validate must not modify its input")
	}
}

// Every bundled CRD has a status subresource, so a create drops status
// before it validates. An unknown status field is still a Strict error,
// because the decoder reports it before status is dropped.
func TestStatusIsDroppedOnCreate(t *testing.T) {
	cnp, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	badType := goodCNP + "status: {derivativePolicies: {x: {enforcing: \"yes\"}}}\n"
	if v := cnp.Validate(obj(t, badType)); len(v) != 0 {
		t.Errorf("CNP with a bad-type status: %s", paths(v))
	}
	mp, _ := For("policy.nomothetes.io/v1alpha1", "ManagedPolicy", 0)
	partial := goodMP + "status: {conditions: [{type: Ready}]}\n"
	if v := mp.Validate(obj(t, partial)); len(v) != 0 {
		t.Errorf("MP with a partial status: %s", paths(v))
	}
	o := obj(t, goodCNP+"status: {bogus: 1}\n")
	got := paths(cnp.Validate(o))
	if !strings.Contains(got, "status.bogus: unknown field") {
		t.Fatalf("an unknown status field must still be reported:\n%s", got)
	}
	if _, ok := o["status"]; !ok {
		t.Fatal("Validate must not modify its input")
	}
}

func TestKafkaIsUnknownOnlyOn120(t *testing.T) {
	k := obj(t, goodCNP)
	tp := k["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
	tp["rules"] = map[string]any{"kafka": []any{map[string]any{"topic": "orders"}}}
	for _, m := range []int{18, 19} {
		s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", m)
		if v := s.Validate(k); len(v) != 0 {
			t.Errorf("minor %d: %s", m, paths(v))
		}
	}
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	got := paths(s.Validate(k))
	if !strings.Contains(got, "spec.ingress[0].toPorts[0].rules.kafka: unknown field") {
		t.Fatalf("1.20 violations:\n%s", got)
	}
}

func TestSchemaRulesAreEnforced(t *testing.T) {
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	noRules := obj(t, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: x}\nspec: {endpointSelector: {}}\n")
	got := paths(s.Validate(noRules))
	if !strings.Contains(got, "spec.ingress: Required value") {
		t.Fatalf("a spec without any rule list must be rejected (CRD anyOf):\n%s", got)
	}
	if !strings.Contains(got, "some validation rules were not checked") {
		t.Fatalf("a Required error stops CEL, as in the API server:\n%s", got)
	}
	noSpec := obj(t, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: x}\n")
	got = paths(s.Validate(noSpec))
	if !strings.Contains(got, "spec or specs must be provided") {
		t.Fatal("1.20 CEL rule must fire")
	}
	badPort := obj(t, strings.Replace(goodCNP, `"8080"`, `"http-not-a-port!"`, 1))
	if len(s.Validate(badPort)) == 0 {
		t.Fatal("bad port must be rejected")
	}
	badName := obj(t, strings.Replace(goodCNP, "name: api", "name: Bad_Name", 1))
	if len(s.Validate(badName)) == 0 {
		t.Fatal("bad name must be rejected")
	}
}

const goodMP = `
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api, namespace: shop}
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api}
    spec: {endpointSelector: {}, ingress: [{}]}
`

func TestManagedPolicyCEL(t *testing.T) {
	s, _ := For("policy.nomothetes.io/v1alpha1", "ManagedPolicy", 0)
	if v := s.Validate(obj(t, goodMP)); len(v) != 0 {
		t.Fatalf("good MP: %s", paths(v))
	}
	cases := []struct{ name, from, to, want string }{
		{"embedded name", "metadata: {name: api}\n    spec", "metadata: {name: other}\n    spec", "embedded metadata.name must be empty or equal metadata.name"},
		{"ccnp in mp", "kind: CiliumNetworkPolicy", "kind: CiliumClusterwideNetworkPolicy", "belong in a ClusterManagedPolicy"},
		{"reserved infix", "metadata: {name: api, namespace: shop}", "metadata: {name: a-nmt-b, namespace: shop}", "must not contain '-nmt-'"},
		{"bad label", "metadata: {name: api}\n", "metadata: {name: api, labels: {\"not a key\": x}}\n", "spec.candidate.metadata.labels: Invalid value"},
		{"neither", "  candidate:", "  candidat:", "spec.resource or spec.candidate must be set"},
	}
	for _, c := range cases {
		got := paths(s.Validate(obj(t, strings.Replace(goodMP, c.from, c.to, 1))))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: violations:\n%s\nwant %q", c.name, got, c.want)
		}
	}
	// An invalid name is not a blocking error type, so CEL still runs.
	both := strings.Replace(strings.Replace(goodMP, "  candidate:", "  candidat:", 1), "name: api, namespace: shop", "name: Bad_Name, namespace: shop", 1)
	got := paths(s.Validate(obj(t, both)))
	if !strings.Contains(got, "metadata.name: Invalid value") || !strings.Contains(got, "spec.resource or spec.candidate must be set") {
		t.Fatalf("both the name error and the CEL error must be reported:\n%s", got)
	}
}

// TestStandaloneObjectWithoutMetadataNeedsAName: getObjectMeta
// (registry/customresource/validator.go) uses an empty ObjectMeta when
// metadata is missing or null, so the API server reports metadata.name:
// Required value, and that Required error also stops CEL.
func TestStandaloneObjectWithoutMetadataNeedsAName(t *testing.T) {
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	for name, y := range map[string]string{
		"no metadata":   "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\n",
		"null metadata": "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: null\n",
	} {
		got := paths(s.Validate(obj(t, y)))
		if !strings.Contains(got, "metadata.name: Required value") {
			t.Errorf("%s: want metadata.name: Required value:\n%s", name, got)
		}
		if !strings.Contains(got, celSkipped) || strings.Contains(got, "spec or specs must be provided") {
			t.Errorf("%s: the Required error must stop CEL:\n%s", name, got)
		}
	}
	// Our CRD does not require metadata in its schema, so the name's Required
	// error alone stops CEL here.
	mp, _ := For("policy.nomothetes.io/v1alpha1", "ManagedPolicy", 0)
	got := paths(mp.Validate(obj(t, "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nspec: {}\n")))
	if !strings.Contains(got, "metadata.name: Required value") || !strings.Contains(got, celSkipped) || strings.Contains(got, "spec.resource or spec.candidate must be set") {
		t.Errorf("MP without metadata: want metadata.name: Required value and no CEL:\n%s", got)
	}
}

// TestValidateEmbedded: an embedded object gets the API server's
// embedded-resource check (objectmeta.Validate with isResourceRoot), which
// requires apiVersion and kind but neither metadata nor a name. Everything
// else is checked as Validate checks it.
func TestValidateEmbedded(t *testing.T) {
	const meta = "metadata: {name: api, namespace: shop}\n"
	for _, m := range CiliumMinors {
		s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", m)
		for name, y := range map[string]string{
			"named":          goodCNP,
			"namespace only": strings.Replace(goodCNP, meta, "metadata: {namespace: shop}\n", 1),
			"no metadata":    strings.Replace(goodCNP, meta, "", 1),
			"null metadata":  strings.Replace(goodCNP, meta, "metadata: null\n", 1),
		} {
			o := obj(t, y)
			if v := s.ValidateEmbedded(o); len(v) != 0 {
				t.Errorf("minor %d, %s: %s", m, name, paths(v))
			}
			if _, ok := obj(t, y)["metadata"]; !ok {
				if _, added := o["metadata"]; added {
					t.Fatal("ValidateEmbedded must not modify its input")
				}
			}
		}
	}
	s, _ := For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	cases := map[string]struct{ from, to, want string }{
		"bad label":     {"namespace: shop}", "namespace: shop, labels: {\"not a key\": x}}", "metadata.labels: Invalid value"},
		"bad namespace": {"namespace: shop}", "namespace: Bad_NS}", "metadata.namespace: Invalid value"},
		"unknown field": {"endpointSelector", "endpointSelectr", "spec.endpointSelectr: unknown field"},
		"bad port":      {`"8080"`, `"http-not-a-port!"`, "spec.ingress[0].toPorts[0].ports[0].port"},
		"no kind":       {"kind: CiliumNetworkPolicy\n", "", "kind: Required value"},
	}
	for name, c := range cases {
		got := paths(s.ValidateEmbedded(obj(t, strings.Replace(goodCNP, c.from, c.to, 1))))
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: violations:\n%s\nwant %q", name, got, c.want)
		}
	}
	noRules := obj(t, "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {namespace: shop}\n")
	if got := paths(s.ValidateEmbedded(noRules)); !strings.Contains(got, "spec or specs must be provided") {
		t.Fatalf("CEL must still run on an embedded object:\n%s", got)
	}
}
