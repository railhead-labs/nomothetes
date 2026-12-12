package selector

import (
	"slices"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAnalyzeCandidateWidening(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	cand := candidate(t, "shop", "api-nmt-c0a1b2c",
		`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}]}]}`)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Add: []*render.Child{cand}})
	if len(a.Flips) != 0 {
		t.Fatalf("a candidate flips nothing: %q", flipStrings(a.Flips))
	}
	if len(a.Widening) != 1 || a.Widening[0].Endpoint.Name != "api-1" || a.Widening[0].Direction != Ingress || a.Widening[0].Candidate != "api-nmt-c0a1b2c" {
		t.Fatalf("widening = %+v", a.Widening)
	}
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.CNP011}) {
		t.Fatalf("findings = %v", got)
	}
}

func TestAnalyzeCandidateOnAllowAllEndpointIsNotWidening(t *testing.T) {
	cand := candidate(t, "shop", "web-nmt-c0a1b2c",
		`{endpointSelector: {matchLabels: {app: web}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}]}]}`)
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{cand}})
	if len(a.Widening) != 0 || len(a.Findings) != 0 {
		t.Fatalf("widening %+v findings %v", a.Widening, findingCodes(a))
	}
}

func TestAnalyzeVisibilityCandidateAllowsNothing(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	vis := candidate(t, "shop", "nmt-visibility-nmt-c0a1b2c", `{endpointSelector: {}, ingress: [{}], egress: [{}]}`)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Add: []*render.Child{vis}})
	if len(a.Widening) != 0 || len(a.L7Bypass) != 0 || len(a.Flips) != 0 {
		t.Fatalf("visibility must be side-effect free: %+v %+v %+v", a.Widening, a.L7Bypass, a.Flips)
	}
}
