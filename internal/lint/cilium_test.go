package lint

import (
	"reflect"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/bundles"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// cnpObject returns a CiliumNetworkPolicy object with the given spec YAML.
func cnpObject(t *testing.T, specYAML string) map[string]any {
	t.Helper()
	var spec map[string]any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": map[string]any{"name": "api"}, "spec": spec}
}

// record returns an emit that renders "CODE detail".
func record() emit {
	return func(code findings.Code, detail string) findings.Finding {
		return findings.New(code, findings.Observed{Detail: detail})
	}
}

func summary(fs []findings.Finding) string {
	var parts []string
	for _, f := range fs {
		parts = append(parts, string(f.Code)+" "+f.Observed.Detail)
	}
	return strings.Join(parts, "|")
}

func TestCiliumFindings(t *testing.T) {
	cases := []struct {
		name, spec, want string
	}{
		{"deny-all rule", "endpointSelector: {}\ningress: [{}]\n", "CNP-004 p.spec.ingress[0]"},
		{"world entity", "endpointSelector: {}\negress: [{toEntities: [world]}]\n", "CNP-005 p.spec.egress[0].toEntities"},
		{"all entity", "endpointSelector: {}\ningress: [{fromEntities: [all]}]\n", "CNP-005 p.spec.ingress[0].fromEntities"},
		{"cidr", "endpointSelector: {}\negress: [{toCIDRSet: [{cidr: 10.0.0.0/8}]}]\n", "CNP-005 p.spec.egress[0].toCIDRSet"},
		{"wildcard fqdn with dns", "endpointSelector: {}\negress:\n- toFQDNs: [{matchPattern: '*.example.com'}]\n- toPorts: [{ports: [{port: '53', protocol: UDP}], rules: {dns: [{matchPattern: '*'}]}}]\n", "CNP-005 p.spec.egress[0].toFQDNs"},
		{"node selector", "nodeSelector: {matchLabels: {role: db}}\ningress: [{fromEntities: [cluster]}]\n", "CNP-006 p.spec.nodeSelector"},
		{"null node selector", "endpointSelector: {matchLabels: {app: api}}\nnodeSelector: null\ningress: [{fromEntities: [cluster]}]\n", ""},
		{"fqdn without dns", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: api.example.com}]}]\n", "CNP-008 p.spec.egress[0].toFQDNs"},
		{"dns rule only on ingress", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: a.example}]}]\ningress:\n- toPorts: [{ports: [{port: '53', protocol: UDP}], rules: {dns: [{matchName: a.example}]}}]\n", "CNP-008 p.spec.egress[0].toFQDNs"},
		{"clean", "endpointSelector: {}\ningress: [{fromEndpoints: [{matchLabels: {app: web}}]}]\n", ""},
	}
	for _, c := range cases {
		got := summary(ciliumFindings(cnpObject(t, c.spec), "p", 20, record()))
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCiliumFindingsWalksSpecs(t *testing.T) {
	obj := map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "specs": []any{
		map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{"fromEndpoints": []any{map[string]any{}}}}},
		map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}},
	}}
	if got := summary(ciliumFindings(obj, "", 20, record())); got != "CNP-004 specs[1].egress[0]" {
		t.Fatalf("got %q", got)
	}
}

func TestL7Support(t *testing.T) {
	cases := []struct {
		ruleType string
		minor    int
		want     l7Status
	}{
		{"kafka", 18, l7Supported}, {"kafka", 19, l7Deprecated}, {"kafka", 20, l7Removed},
		{"l7proto", 18, l7Deprecated}, {"l7proto", 19, l7Deprecated}, {"l7proto", 20, l7Removed},
		{"l7", 18, l7Deprecated}, {"l7", 20, l7Removed},
	}
	for _, c := range cases {
		if got := l7Support(c.ruleType, c.minor); got != c.want {
			t.Errorf("l7Support(%s, %d) = %d, want %d", c.ruleType, c.minor, got, c.want)
		}
	}
}

func TestWithoutRemovedL7(t *testing.T) {
	obj := cnpObject(t, "endpointSelector: {}\ningress:\n- toPorts:\n  - {ports: [{port: '9092', protocol: TCP}], rules: {kafka: [{topic: a}]}}\n  - {ports: [{port: '80', protocol: TCP}], rules: {http: [{method: GET}], l7proto: x}}\n")
	got := withoutRemovedL7(obj)
	ports := got["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["toPorts"].([]any)
	if _, ok := ports[0].(map[string]any)["rules"]; ok {
		t.Fatal("a rules object left empty must be dropped")
	}
	rules := ports[1].(map[string]any)["rules"].(map[string]any)
	if _, ok := rules["l7proto"]; ok || rules["http"] == nil {
		t.Fatalf("rules = %v", rules)
	}
	orig := obj["spec"].(map[string]any)["ingress"].([]any)[0].(map[string]any)["toPorts"].([]any)[0].(map[string]any)
	if _, ok := orig["rules"]; !ok {
		t.Fatal("the input must not be modified")
	}
}

// TestWithoutRemovedL7LeavesTheRestToTheSchema: withoutRemovedL7 removes only
// what CNP-013 reports. A rules object that was empty already, and an empty or
// null removed type, stay for the schema check, which rejects them on 1.20.
func TestWithoutRemovedL7LeavesTheRestToTheSchema(t *testing.T) {
	s, err := bundles.For("cilium.io/v2", "CiliumNetworkPolicy", 20)
	if err != nil {
		t.Fatal(err)
	}
	for _, rules := range []string{"{}", "{kafka: []}", "{kafka: null}", "{http: [{method: GET}], kafka: []}"} {
		obj := cnpObject(t, "endpointSelector: {}\ningress: [{toPorts: [{ports: [{port: '80', protocol: TCP}], rules: "+rules+"}]}]\n")
		got := withoutRemovedL7(obj)
		if !reflect.DeepEqual(got, obj) {
			t.Errorf("rules %s: withoutRemovedL7 changed the object: %v", rules, got)
		}
		if v := s.Validate(got); len(v) == 0 {
			t.Errorf("rules %s: the schema check must still reject it on 1.20", rules)
		}
		if fs := summary(ciliumFindings(obj, "", 20, record())); fs != "" {
			t.Errorf("rules %s: ciliumFindings = %q, want nothing (the schema check reports it)", rules, fs)
		}
	}
}
