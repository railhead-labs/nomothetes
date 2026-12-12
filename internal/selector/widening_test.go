package selector

import (
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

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

func wideningStrings(ws []Widening) []string {
	var out []string
	for _, w := range ws {
		out = append(out, w.Candidate+" "+w.Endpoint.Namespace+"/"+w.Endpoint.Name+" "+string(w.Direction))
	}
	return out
}

// A default-deny endpoint that the candidate does not select gets no
// widening: the candidate's allows never apply there.
func TestAnalyzeWideningNeedsTheCandidateToSelect(t *testing.T) {
	live := cnp(t, "shop", "all", `{endpointSelector: {}, ingress: [{}]}`)
	cand := candidate(t, "shop", "api-nmt-c0a1b2c",
		`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}]}]}`)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Add: []*render.Child{cand}})
	if !a.Before[1].IngressDefaultDeny || !a.Before[2].IngressDefaultDeny {
		t.Fatalf("web-1 and db-1 must already be ingress default-deny: %+v", a.Before)
	}
	if got, want := wideningStrings(a.Widening), []string{"api-nmt-c0a1b2c shop/api-1 ingress"}; !slices.Equal(got, want) {
		t.Fatalf("widening = %q, want %q", got, want)
	}
	if len(a.Findings) != 1 || a.Findings[0].Code != findings.CNP011 || a.Findings[0].Observed.Detail != "1 endpoint-directions are already default-deny" {
		t.Fatalf("findings = %+v, want one CNP-011 for 1 endpoint-direction", a.Findings)
	}
}

// Widening is judged on the state after the change: a primary in the same
// change that turns an endpoint default-deny makes the candidate's allows
// apply at once, and one that stops selecting an endpoint takes the widening
// away.
func TestAnalyzeWideningUsesTheStateAfterTheChange(t *testing.T) {
	candSpec := `{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: db}}]}]}`

	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{
		primary(t, "shop", "api", apiIngressFromWeb),
		candidate(t, "shop", "api-nmt-c0a1b2c", candSpec),
	}})
	if got, want := flipStrings(a.Flips), []string{"shop/api-1 ingress on"}; !slices.Equal(got, want) {
		t.Fatalf("default-deny only after: flips = %q, want %q", got, want)
	}
	if got, want := wideningStrings(a.Widening), []string{"api-nmt-c0a1b2c shop/api-1 ingress"}; !slices.Equal(got, want) {
		t.Fatalf("default-deny only after: widening = %q, want %q", got, want)
	}
	if !slices.Contains(findingCodes(a), findings.CNP011) {
		t.Fatalf("default-deny only after: findings = %v, want CNP-011", findingCodes(a))
	}

	live := cnp(t, "shop", "api", apiIngressFromWeb)
	a = mustAnalyze(t, AnalyzeInput{
		Live:    liveOf(live),
		Replace: []*unstructured.Unstructured{live},
		Add: []*render.Child{
			primary(t, "shop", "api", `{endpointSelector: {matchLabels: {app: db}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]}`),
			candidate(t, "shop", "api-nmt-c0a1b2c", candSpec),
		},
	})
	if got, want := flipStrings(a.Flips), []string{"shop/api-1 ingress off", "shop/db-1 ingress on"}; !slices.Equal(got, want) {
		t.Fatalf("default-deny only before: flips = %q, want %q", got, want)
	}
	if len(a.Widening) != 0 || slices.Contains(findingCodes(a), findings.CNP011) {
		t.Fatalf("default-deny only before: widening = %q, findings = %v; want none and no CNP-011", wideningStrings(a.Widening), findingCodes(a))
	}
}
