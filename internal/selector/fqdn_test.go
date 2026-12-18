package selector

import (
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAnalyzeFQDNNeedsDNSRule(t *testing.T) {
	without := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]}`
	with := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}, {toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchPattern: "*"}]}}]}]}`
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", without)}})
	if !slices.Contains(findingCodes(a), findings.CNP008) {
		t.Fatalf("findings = %v, want CNP-008", findingCodes(a))
	}
	a = mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", with)}})
	if slices.Contains(findingCodes(a), findings.CNP008) {
		t.Fatalf("findings = %v, want no CNP-008", findingCodes(a))
	}
}

// With enable-non-default-deny-policies false the operator writes no
// candidate and deletes an existing one (CNP-012, ShadowUnsafe), so a
// candidate's DNS rule, the change's own or a live one, never runs the DNS
// proxy.
func TestAnalyzeFQDNCandidatesFollowNonDefaultDeny(t *testing.T) {
	fqdn := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]}`
	dns := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchPattern: "*"}]}}]}]}`
	for _, ndd := range []bool{true, false} {
		cfg := analyzeCfg
		cfg.NonDefaultDenyPolicies = ndd
		inputs := map[string]AnalyzeInput{
			"the change's candidate": {Config: cfg, Add: []*render.Child{primary(t, "shop", "api", fqdn), candidate(t, "shop", "api-nmt-c0a1b2c", dns)}},
			"a live candidate":       {Config: cfg, Live: liveOf(candidate(t, "shop", "other-nmt-c0a1b2c", dns).Object), Add: []*render.Child{primary(t, "shop", "api", fqdn)}},
		}
		for name, in := range inputs {
			a := mustAnalyze(t, in)
			if got := slices.Contains(findingCodes(a), findings.CNP008); got == ndd {
				t.Errorf("%s, enable-non-default-deny-policies %v: CNP-008 = %v (findings %v)", name, ndd, got, findingCodes(a))
			}
		}
	}
}

// The DNS rule that runs the DNS proxy may sit in any policy that applies
// after the change, not only in the policy with toFQDNs. One that the change
// removes through Replace no longer applies. CNP-008's detail counts the
// endpoints left without one.
func TestAnalyzeFQDNFindsTheDNSRuleInAnyAppliedPolicy(t *testing.T) {
	const (
		apiAndWeb  = `{matchExpressions: [{key: app, operator: In, values: [api, web]}]}`
		fqdnEgress = `{toFQDNs: [{matchName: example.com}], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}`
		dnsEgress  = `{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: ANY}], rules: {dns: [{matchPattern: "*"}]}}]}`
		fqdn       = `{endpointSelector: ` + apiAndWeb + `, egress: [` + fqdnEgress + `]}`
		fqdnAndDNS = `{endpointSelector: ` + apiAndWeb + `, egress: [` + fqdnEgress + `, ` + dnsEgress + `]}`
		dnsAll     = `{endpointSelector: {}, egress: [` + dnsEgress + `]}`
		dnsAPI     = `{endpointSelector: {matchLabels: {app: api}}, egress: [` + dnsEgress + `]}`
	)
	liveAPI := cnp(t, "shop", "api", fqdnAndDNS)
	cases := []struct {
		name   string
		in     AnalyzeInput
		detail string // CNP-008's detail, or "" for no CNP-008
	}{
		{"no DNS rule", AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", fqdn)}},
			"2 endpoints have no L7 DNS rule"},
		{"DNS rule in another live policy", AnalyzeInput{Live: liveOf(cnp(t, "shop", "dns", dnsAll)), Add: []*render.Child{primary(t, "shop", "api", fqdn)}},
			""},
		{"DNS rule in another live policy for one endpoint", AnalyzeInput{Live: liveOf(cnp(t, "shop", "dns", dnsAPI)), Add: []*render.Child{primary(t, "shop", "api", fqdn)}},
			"1 endpoints have no L7 DNS rule"},
		{"DNS rule in a candidate", AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", fqdn), candidate(t, "shop", "api-nmt-c0a1b2c", dnsAll)}},
			""},
		{"DNS rule in a live policy the change replaces", AnalyzeInput{Live: liveOf(liveAPI), Replace: []*unstructured.Unstructured{liveAPI}, Add: []*render.Child{primary(t, "shop", "api", fqdn)}},
			"2 endpoints have no L7 DNS rule"},
	}
	if !analyzeCfg.NonDefaultDenyPolicies {
		t.Fatal("the candidate case needs enable-non-default-deny-policies true in analyzeCfg")
	}
	for _, c := range cases {
		a := mustAnalyze(t, c.in)
		var got []string
		for _, f := range a.Findings {
			if f.Code == findings.CNP008 {
				if f.Observed.Kind != "CiliumNetworkPolicy" || f.Observed.Namespace != "shop" || f.Observed.Name != "api" {
					t.Errorf("%s: CNP-008 names %+v, want the primary shop/api", c.name, f.Observed)
				}
				got = append(got, f.Observed.Detail)
			}
		}
		var want []string
		if c.detail != "" {
			want = []string{c.detail}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: CNP-008 details = %q, want %q (findings %v)", c.name, got, want, findingCodes(a))
		}
	}
}
