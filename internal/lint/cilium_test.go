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
		// The DNS rule has ports but no L3 peer, so it allows DNS to every
		// destination, world included.
		{"wildcard fqdn with dns", "endpointSelector: {}\negress:\n- toFQDNs: [{matchPattern: '*.example.com'}]\n- toPorts: [{ports: [{port: '53', protocol: UDP}], rules: {dns: [{matchPattern: '*'}]}}]\n", "CNP-005 p.spec.egress[0].toFQDNs|CNP-005 p.spec.egress[1].toPorts"},
		{"node selector", "nodeSelector: {matchLabels: {role: db}}\ningress: [{fromEntities: [cluster]}]\n", "CNP-006 p.spec.nodeSelector"},
		{"null node selector", "endpointSelector: {matchLabels: {app: api}}\nnodeSelector: null\ningress: [{fromEntities: [cluster]}]\n", ""},
		{"fqdn without dns", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: api.example.com}]}]\n", "CNP-008 p.spec.egress[0].toFQDNs"},
		{"dns rule only on ingress", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: a.example}]}]\ningress:\n- toPorts: [{ports: [{port: '53', protocol: UDP}], rules: {dns: [{matchName: a.example}]}}]\n", "CNP-005 p.spec.ingress[0].toPorts|CNP-008 p.spec.egress[0].toFQDNs"},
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
		obj := cnpObject(t, "endpointSelector: {}\ningress: [{fromEndpoints: [{}], toPorts: [{ports: [{port: '80', protocol: TCP}], rules: "+rules+"}]}]\n")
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

// TestAllowRuleWithoutL3Peer: an allow rule with toPorts or icmps but no L3
// peer field allows every identity at L3, world included (Cilium 1.18.17
// pkg/policy/rule.go, mergeIngress and mergeEgress: "an empty slice of
// EndpointSelector indicates that the rule allows all at L3"). A rule with no
// field at all allows nothing and stays CNP-004. A null is absent, as the API
// server prunes it.
func TestAllowRuleWithoutL3Peer(t *testing.T) {
	ports := "toPorts: [{ports: [{port: '80', protocol: TCP}]}]"
	cases := []struct {
		name, spec, want string
	}{
		{"ingress ports only", "endpointSelector: {}\ningress: [{" + ports + "}]\n", "CNP-005 p.spec.ingress[0].toPorts"},
		{"egress ports only", "endpointSelector: {}\negress: [{" + ports + "}]\n", "CNP-005 p.spec.egress[0].toPorts"},
		{"icmps only", "endpointSelector: {}\negress: [{icmps: [{fields: [{type: 8}]}]}]\n", "CNP-005 p.spec.egress[0].icmps"},
		{"null peer with ports", "endpointSelector: {}\ningress: [{fromEndpoints: null, " + ports + "}]\n", "CNP-005 p.spec.ingress[0].toPorts"},
		{"fromRequires is no peer", "endpointSelector: {}\ningress: [{fromRequires: [{matchLabels: {env: prod}}], " + ports + "}]\n", "CNP-005 p.spec.ingress[0].toPorts"},
		{"empty toFQDNs adds no peer", "endpointSelector: {}\negress: [{toFQDNs: [], " + ports + "}]\n", "CNP-005 p.spec.egress[0].toPorts"},
		{"empty toServices adds no peer", "endpointSelector: {}\negress: [{toServices: [], " + ports + "}]\n", "CNP-005 p.spec.egress[0].toPorts"},
		{"all-null toFQDNs entry is no toFQDNs rule", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: null, matchPattern: null}], " + ports + "}]\n", "CNP-005 p.spec.egress[0].toPorts"},
		{"all-null toFQDNs entry needs no DNS rule", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: null}]}]\n", ""},
		{"null peer only", "endpointSelector: {}\ningress: [{fromEndpoints: null}]\n", "CNP-004 p.spec.ingress[0]"},
		{"null fields only", "endpointSelector: {}\negress: [{toPorts: null, toFQDNs: null}]\n", "CNP-004 p.spec.egress[0]"},
		{"empty fromEndpoints selects nothing", "endpointSelector: {}\ningress: [{fromEndpoints: [], " + ports + "}]\n", ""},
		{"endpoint peer with ports", "endpointSelector: {}\ningress: [{fromEndpoints: [{matchLabels: {app: web}}], " + ports + "}]\n", ""},
		{"deny rule with ports only", "endpointSelector: {}\ningress: [{fromEndpoints: [{}]}]\ningressDeny: [{" + ports + "}]\n", ""},
		{"empty toPorts", "endpointSelector: {}\ningress: [{toPorts: []}]\n", ""},
	}
	for _, c := range cases {
		got := summary(ciliumFindings(cnpObject(t, c.spec), "p", 20, record()))
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// TestPeerlessRuleNamingNoPort: Cilium 1.18.17 merges a rule's L4 entries
// from each toPorts entry's ports (PortRule.GetPortProtocols) and each icmps
// entry's fields (ICMPRule.GetPortProtocols). A peerless rule whose entries
// name no port and no ICMP field merges nothing: it turns its direction on
// and allows nothing, as `- {}` does (CNP-004 at the rule). The CRD schema
// accepts every shape here on 1.18, 1.19 and 1.20, an entry with L7 rules or
// serverNames and no ports included. A rule with at least one named port or
// ICMP field keeps CNP-005.
func TestPeerlessRuleNamingNoPort(t *testing.T) {
	port := "{ports: [{port: '80', protocol: TCP}]}"
	cases := []struct {
		name, spec, want string
	}{
		{"empty toPorts entry", "endpointSelector: {}\ningress: [{toPorts: [{}]}]\n", "CNP-004 p.spec.ingress[0]"},
		{"null ports", "endpointSelector: {}\ningress: [{toPorts: [{ports: null}]}]\n", "CNP-004 p.spec.ingress[0]"},
		{"empty ports", "endpointSelector: {}\negress: [{toPorts: [{ports: []}]}]\n", "CNP-004 p.spec.egress[0]"},
		{"empty fields", "endpointSelector: {}\negress: [{icmps: [{fields: []}]}]\n", "CNP-004 p.spec.egress[0]"},
		{"null fields", "endpointSelector: {}\ningress: [{icmps: [{fields: null}]}]\n", "CNP-004 p.spec.ingress[0]"},
		{"empty icmps entry", "endpointSelector: {}\negress: [{icmps: [{}]}]\n", "CNP-004 p.spec.egress[0]"},
		{"L7 rules without ports", "endpointSelector: {}\ningress: [{toPorts: [{rules: {http: [{method: GET}]}}]}]\n", "CNP-004 p.spec.ingress[0]"},
		{"serverNames without ports", "endpointSelector: {}\negress: [{toPorts: [{serverNames: [a.example]}]}]\n", "CNP-004 p.spec.egress[0]"},
		{"two entries without ports", "endpointSelector: {}\ningress: [{toPorts: [{}, {ports: null}]}]\n", "CNP-004 p.spec.ingress[0]"},
		{"mixed toPorts entries", "endpointSelector: {}\ningress: [{toPorts: [{}, " + port + "]}]\n", "CNP-005 p.spec.ingress[0].toPorts"},
		{"mixed icmps entries", "endpointSelector: {}\negress: [{icmps: [{fields: []}, {fields: [{type: 8}]}]}]\n", "CNP-005 p.spec.egress[0].icmps"},
		{"named port", "endpointSelector: {}\ningress: [{toPorts: [" + port + "]}]\n", "CNP-005 p.spec.ingress[0].toPorts"},
		{"named ICMP field", "endpointSelector: {}\negress: [{icmps: [{fields: [{type: 8}]}]}]\n", "CNP-005 p.spec.egress[0].icmps"},
	}
	for _, minor := range []int{18, 19, 20} {
		s, err := bundles.For("cilium.io/v2", "CiliumNetworkPolicy", minor)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cases {
			obj := cnpObject(t, c.spec)
			if v := s.Validate(obj); len(v) != 0 {
				t.Errorf("1.%d %s: the schema must accept it: %v", minor, c.name, v)
			}
			if got := summary(ciliumFindings(obj, "p", minor, record())); got != c.want {
				t.Errorf("1.%d %s: got %q, want %q", minor, c.name, got, c.want)
			}
		}
	}
	// The rule's other checks still run: CNP-013 reports a removed L7 type in
	// an entry without ports.
	kafka := cnpObject(t, "endpointSelector: {}\ningress: [{toPorts: [{rules: {kafka: [{topic: a}]}}]}]\n")
	if got, want := summary(ciliumFindings(kafka, "p", 20, record())), "CNP-004 p.spec.ingress[0]|CNP-013 p.spec.ingress[0].toPorts[0].rules.kafka"; got != want {
		t.Errorf("kafka without ports on 1.20: got %q, want %q", got, want)
	}
}
