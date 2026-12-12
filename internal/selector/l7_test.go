package selector

import (
	"slices"
	"strconv"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAnalyzeL7Bypass(t *testing.T) {
	cases := []struct {
		name string
		live string // spec of the enforcing policy on app=api
		cand string // spec of the candidate
		want []string
	}{
		{"L4-only on the HTTP port from the same peers", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"L3-only from the same peers", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"every peer on every port", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{toPorts: [{ports: [{port: "0"}]}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		// No CiliumEndpoint carries app=reporter or team=reporting (a CronJob,
		// or an app not deployed yet). Pods that start later may match, so
		// overlap is undecided and the entry is reported.
		{"same peers without a matching endpoint",
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: reporter}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: reporter}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"candidate peers without a matching endpoint", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {team: reporting}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"L7 rule peers without a matching endpoint",
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {team: reporting}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			[]string{"shop/api-1 ingress 80/TCP"}},
		{"other peers do not bypass", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			nil},
		{"another port does not bypass", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "81", protocol: TCP}]}]}]}`,
			nil},
		{"HTTP rules combine and do not bypass", apiHTTPFromWeb,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: POST}]}}]}]}`,
			nil},
		{"no bypass where the endpoint is not default-deny",
			`{endpointSelector: {matchLabels: {app: api}}, enableDefaultDeny: {ingress: false}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`,
			nil},
		{"DNS star bypasses DNS filtering",
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchName: example.com}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: UDP}], rules: {dns: [{matchPattern: "*"}]}}]}]}`,
			[]string{"shop/api-1 egress 53/UDP"}},
		{"FQDN peers overlap other external peers",
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toFQDNs: [{matchName: api.example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`,
			`{endpointSelector: {matchLabels: {app: api}}, egress: [{toCIDR: [192.0.2.0/24], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]}`,
			[]string{"shop/api-1 egress 443/TCP"}},
	}
	for _, c := range cases {
		a := mustAnalyze(t, AnalyzeInput{
			Live: liveOf(cnp(t, "shop", "api", c.live)),
			Add:  []*render.Child{candidate(t, "shop", "api-nmt-c0a1b2c", c.cand)},
		})
		var got []string
		for _, b := range a.L7Bypass {
			got = append(got, b.Endpoint.Namespace+"/"+b.Endpoint.Name+" "+string(b.Direction)+" "+strconv.Itoa(int(b.Port))+"/"+b.Protocol)
			if b.Candidate != "api-nmt-c0a1b2c" {
				t.Errorf("%s: candidate = %q", c.name, b.Candidate)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: L7Bypass = %q, want %q", c.name, got, c.want)
		}
		if has := slices.Contains(findingCodes(a), findings.CNP009); has != (len(c.want) > 0) {
			t.Errorf("%s: CNP-009 present = %v", c.name, has)
		}
	}
}

func TestAnalyzeLiveCandidatesDoNotFilter(t *testing.T) {
	// Another policy's live candidate with HTTP rules is not an enforcing L7 filter.
	other := candidate(t, "shop", "other-nmt-c111111", apiHTTPFromWeb).Object
	enforcing := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{
		Live: liveOf(enforcing, other),
		Add: []*render.Child{candidate(t, "shop", "api-nmt-c0a1b2c",
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}]}]}]}`)},
	})
	if len(a.L7Bypass) != 0 {
		t.Fatalf("L7Bypass = %+v", a.L7Bypass)
	}
}

func TestPortNumber(t *testing.T) {
	cases := map[portProto]int32{
		{port: "8080", endPort: 8090}: 8080,
		everyPort:                     0,
		{port: "http"}:                0,
	}
	for p, want := range cases {
		if got := p.number(); got != want {
			t.Errorf("%+v.number() = %d, want %d", p, got, want)
		}
	}
}
