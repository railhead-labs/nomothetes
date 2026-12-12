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
