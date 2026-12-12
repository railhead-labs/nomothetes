package selector

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// obj decodes a YAML object for tests. YAML keeps the tests readable.
func obj(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	j, err := yaml.YAMLToJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(j); err != nil {
		t.Fatal(err)
	}
	return u
}

func mustPolicy(t *testing.T, cfg Config, doc string) *policy {
	t.Helper()
	p, err := parsePolicy(obj(t, doc), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

var nddOn = Config{NonDefaultDenyPolicies: true}

func TestParsePolicyDefaultDeny(t *testing.T) {
	cases := []struct {
		name             string
		cfg              Config
		spec             string
		ingress, egress  bool // defaultDeny
		ingPres, egrPres bool // present
		ingDenyOnly      bool
	}{
		{"ingress rule", nddOn, `{endpointSelector: {}, ingress: [{fromEntities: [world]}]}`, true, false, true, false, false},
		{"empty ingress rule is deny-all", nddOn, `{endpointSelector: {}, ingress: [{}]}`, true, false, true, false, false},
		{"deny-only direction", nddOn, `{endpointSelector: {}, ingressDeny: [{fromEntities: [world]}]}`, true, false, true, false, true},
		{"enableDefaultDeny false is honoured", nddOn, `{endpointSelector: {}, ingress: [{}], egress: [{}], enableDefaultDeny: {ingress: false, egress: false}}`, false, false, true, true, false},
		{"enableDefaultDeny false is forced on when the agent option is off", Config{}, `{endpointSelector: {}, ingress: [{}], enableDefaultDeny: {ingress: false}}`, true, false, true, false, false},
		{"enableDefaultDeny true without rules does nothing", nddOn, `{endpointSelector: {}, egress: [{}], enableDefaultDeny: {ingress: true}}`, false, true, false, true, false},
	}
	for _, c := range cases {
		p := mustPolicy(t, c.cfg, "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: "+c.spec+"}")
		r := p.rules[0]
		if r.dirs[0].defaultDeny != c.ingress || r.dirs[1].defaultDeny != c.egress ||
			r.dirs[0].present != c.ingPres || r.dirs[1].present != c.egrPres || r.dirs[0].denyOnly != c.ingDenyOnly {
			t.Errorf("%s: ingress %+v egress %+v", c.name, r.dirs[0], r.dirs[1])
		}
	}
}

func TestParsePolicyRejectsWhatTheAgentRejects(t *testing.T) {
	cases := map[string]string{
		"no spec":            `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}}`,
		"empty rule lists":   `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, ingress: []}}`,
		"no selector":        `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {ingress: [{}]}}`,
		"both selectors":     `{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: p}, spec: {endpointSelector: {}, nodeSelector: {}, ingress: [{}]}}`,
		"CNP nodeSelector":   `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {nodeSelector: {}, ingress: [{}]}}`,
		"bad selector":       `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {matchExpressions: [{key: a, operator: In}]}, ingress: [{}]}}`,
		"bad peer selector":  `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {"a b": c}}]}]}}`,
		"CNP without ns":     `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p}, spec: {endpointSelector: {}, ingress: [{}]}}`,
		"not a Cilium kind":  `{apiVersion: v1, kind: ConfigMap, metadata: {name: p}}`,
		"ingress not a list": `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, ingress: {}}}`,
		"unknown protocol":   `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [{toPorts: [{ports: [{port: "80", protocol: HTTP}]}]}]}}`,
		"protocol a number":  `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [{toPorts: [{ports: [{port: "80", protocol: 6}]}]}]}}`,
	}
	for name, doc := range cases {
		if _, err := parsePolicy(obj(t, doc), nddOn); err == nil {
			t.Errorf("%s: parsePolicy should fail", name)
		}
	}
}

func TestParsePolicySpecsAndNodeRules(t *testing.T) {
	p := mustPolicy(t, nddOn, `
apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata: {name: p}
specs:
- {endpointSelector: {matchLabels: {app: a}}, ingress: [{}]}
- {nodeSelector: {}, ingress: [{}]}
`)
	if len(p.rules) != 2 || p.rules[0].node || !p.rules[1].node || p.namespace != "" {
		t.Fatalf("rules = %+v", p.rules)
	}
}

func TestParsePolicyCandidate(t *testing.T) {
	doc := `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: NAME, namespace: shop, labels: LABELS}, spec: {endpointSelector: {}, ingress: [{}]}}`
	managed := `{app.kubernetes.io/managed-by: nomothetes}`
	cases := []struct {
		name, labels string
		want         bool
	}{
		{"api-nmt-c0a1b2c", managed, true},
		{"api-nmt-c0a1b2c", `{}`, false},
		{"api", managed, false},
		{"api-nmt-probe", managed, false},
	}
	for _, c := range cases {
		d := strings.NewReplacer("NAME", c.name, "LABELS", c.labels).Replace(doc)
		if got := mustPolicy(t, nddOn, d).candidate; got != c.want {
			t.Errorf("%s %s: candidate = %v", c.name, c.labels, got)
		}
	}
}

func TestParseAllow(t *testing.T) {
	base := `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [RULE]}}`
	cases := []struct {
		name     string
		rule     string
		nAllows  int
		all      bool
		external bool
		l3Only   bool
		fqdn     bool
	}{
		{"empty rule allows nothing", `{}`, 0, false, false, false, false},
		{"empty peer list allows nothing", `{toEndpoints: [], toPorts: [{ports: [{port: "80"}]}]}`, 0, false, false, false, false},
		{"entity none allows nothing", `{toEntities: [none]}`, 0, false, false, false, false},
		{"ports without peers allow every peer", `{toPorts: [{ports: [{port: "80"}]}]}`, 1, true, false, false, false},
		{"L3 only", `{toEndpoints: [{}]}`, 1, false, false, true, false},
		{"FQDN peers are external", `{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443"}]}]}`, 1, false, true, false, true},
		{"CIDR peers are external", `{toCIDR: [10.0.0.0/8]}`, 1, false, true, true, false},
		{"services count as every peer", `{toServices: [{k8sService: {serviceName: s, namespace: shop}}]}`, 1, true, false, true, false},
		{"empty FQDN list is no L3 field", `{toFQDNs: [], toPorts: [{ports: [{port: "443"}]}]}`, 1, true, false, false, false},
		{"empty services list is no L3 field", `{toServices: [], toPorts: [{ports: [{port: "443"}]}]}`, 1, true, false, false, false},
		{"empty groups list is no L3 field", `{toGroups: [], toPorts: [{ports: [{port: "443"}]}]}`, 1, true, false, false, false},
		{"empty FQDN list alone allows nothing", `{toFQDNs: []}`, 0, false, false, false, false},
		// One explicitly empty endpoint, entity, CIDR, CIDR-set or node list
		// selects nothing even beside a filled-in L3 field (Cilium 1.18 to 1.20).
		{"empty endpoint list beside a CIDR allows nothing", `{toEndpoints: [], toCIDR: [169.254.20.10/32], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}`, 0, false, false, false, false},
		{"empty entity list beside endpoints allows nothing", `{toEntities: [], toEndpoints: [{}]}`, 0, false, false, false, false},
		{"empty node list beside entities allows nothing", `{toNodes: [], toEntities: [world]}`, 0, false, false, false, false},
		// The service watcher appends generated entries only to toEndpoints or
		// toCIDRSet, so only an empty one of those two survives beside toServices.
		{"empty CIDR list beside services allows nothing", `{toCIDR: [], toServices: [{k8sService: {serviceName: s, namespace: shop}}]}`, 0, false, false, false, false},
		{"empty entity list beside services allows nothing", `{toEntities: [], toServices: [{k8sService: {serviceName: kube-dns, namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}`, 0, false, false, false, false},
		{"empty node list beside services allows nothing", `{toNodes: [], toServices: [{k8sService: {serviceName: s, namespace: shop}}]}`, 0, false, false, false, false},
		{"empty endpoint list beside services counts as every peer", `{toEndpoints: [], toServices: [{k8sService: {serviceName: s, namespace: shop}}]}`, 1, true, false, true, false},
		{"empty CIDR-set list beside services counts as every peer", `{toCIDRSet: [], toServices: [{k8sService: {serviceName: s, namespace: shop}}]}`, 1, true, false, true, false},
	}
	for _, c := range cases {
		p := mustPolicy(t, nddOn, strings.Replace(base, "RULE", c.rule, 1))
		allows := p.rules[0].dirs[1].allows
		if len(allows) != c.nAllows {
			t.Errorf("%s: %d allows, want %d", c.name, len(allows), c.nAllows)
			continue
		}
		if c.nAllows == 0 {
			continue
		}
		a := allows[0]
		if a.peers.all != c.all || a.peers.external != c.external || a.l3Only != c.l3Only || a.fqdn != c.fqdn {
			t.Errorf("%s: allow = %+v", c.name, a)
		}
	}
}

// A toPorts entry without ports allows nothing in Cilium 1.18 to 1.20: the
// agent merges one filter per listed port and fills in no default.
func TestParseAllowPortlessToPorts(t *testing.T) {
	base := `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [RULE]}}`
	cases := []struct {
		name    string
		rule    string
		nAllows int
		nPorts  int
	}{
		{"empty toPorts entry allows nothing", `{toEndpoints: [{}], toPorts: [{}]}`, 0, 0},
		{"empty ports list without peers allows nothing", `{toPorts: [{ports: []}]}`, 0, 0},
		{"L7 rules without ports allow nothing", `{toEndpoints: [{}], toPorts: [{rules: {http: [{method: GET}]}}]}`, 0, 0},
		{"portless entry is dropped beside one with ports", `{toEndpoints: [{}], toPorts: [{}, {ports: [{port: "80"}]}]}`, 1, 1},
		{"portless entry with icmps keeps the ICMP allow", `{toEndpoints: [{}], toPorts: [{}], icmps: [{fields: [{type: 8}]}]}`, 1, 0},
	}
	for _, c := range cases {
		p := mustPolicy(t, nddOn, strings.Replace(base, "RULE", c.rule, 1))
		d := p.rules[0].dirs[1]
		if !d.present {
			t.Errorf("%s: egress should be present", c.name)
		}
		if len(d.allows) != c.nAllows {
			t.Errorf("%s: %d allows, want %d", c.name, len(d.allows), c.nAllows)
			continue
		}
		if c.nAllows == 0 {
			continue
		}
		if a := d.allows[0]; len(a.ports) != c.nPorts || a.l3Only {
			t.Errorf("%s: allow = %+v", c.name, a)
		}
	}
}

func TestParsePortRule(t *testing.T) {
	base := `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: p, namespace: shop}, spec: {endpointSelector: {}, egress: [{toPorts: [PORTS]}]}}`
	cases := []struct {
		name  string
		ports string
		l7    l7Kind
		dns   bool
		first portProto
	}{
		{"L4 only, number port", `{ports: [{port: 80, protocol: tcp}]}`, l7None, false, portProto{port: "80", protocol: "TCP"}},
		{"range", `{ports: [{port: "8000", endPort: 8080}]}`, l7None, false, portProto{port: "8000", endPort: 8080, protocol: "ANY"}},
		{"HTTP filters", `{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}`, l7Filter, false, portProto{port: "80", protocol: "TCP"}},
		{"DNS names filter", `{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchName: example.com}]}}`, l7Filter, true, portProto{port: "53", protocol: "ANY"}},
		{"DNS star lets every name pass", `{ports: [{port: "53", protocol: UDP}], rules: {dns: [{matchPattern: "*"}, {matchName: a.b}]}}`, l7DNSAll, true, portProto{port: "53", protocol: "UDP"}},
		{"Kafka filters", `{ports: [{port: "9092", protocol: TCP}], rules: {kafka: [{topic: t}]}}`, l7Filter, false, portProto{port: "9092", protocol: "TCP"}},
	}
	for _, c := range cases {
		p := mustPolicy(t, nddOn, strings.Replace(base, "PORTS", c.ports, 1))
		pr := p.rules[0].dirs[1].allows[0].ports[0]
		if pr.l7 != c.l7 || pr.dns != c.dns || len(pr.ports) != 1 || pr.ports[0] != c.first {
			t.Errorf("%s: portRule = %+v", c.name, pr)
		}
	}
}

func TestParseNetworkPolicy(t *testing.T) {
	cases := []struct {
		name            string
		spec            string
		ingress, egress bool
	}{
		{"no policyTypes means ingress", `{podSelector: {}}`, true, false},
		{"egress rules add egress", `{podSelector: {}, egress: [{}]}`, true, true},
		{"policyTypes Egress only", `{podSelector: {}, policyTypes: [Egress]}`, false, true},
		{"policyTypes both", `{podSelector: {}, policyTypes: [Ingress, Egress]}`, true, true},
		{"ingress rules count even with policyTypes Egress", `{podSelector: {}, policyTypes: [Egress], ingress: [{}]}`, true, true},
	}
	for _, c := range cases {
		np, err := parseNetworkPolicy(obj(t, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: n, namespace: shop}, spec: "+c.spec+"}"))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if np.ingress != c.ingress || np.egress != c.egress {
			t.Errorf("%s: ingress=%v egress=%v", c.name, np.ingress, np.egress)
		}
	}
}
