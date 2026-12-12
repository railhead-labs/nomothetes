package selector

import (
	"slices"
	"testing"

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
