package selector

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

var (
	epDB  = ep("shop", "db-1", "k8s:app=db", "k8s:io.kubernetes.pod.namespace=shop")
	epDNS = ep("kube-system", "coredns-1", "k8s:k8s-app=kube-dns", "k8s:io.kubernetes.pod.namespace=kube-system")

	analyzeEPs = []Endpoint{epAPI, epWeb, epDB, epDNS}
	analyzeCfg = Config{ClusterName: "default", NonDefaultDenyPolicies: true, EnablePolicy: "default", K8sNetworkPolicy: true}
)

func primary(t *testing.T, ns, name, spec string) *render.Child {
	t.Helper()
	return &render.Child{Role: v1alpha1.RolePrimary, Object: cnp(t, ns, name, spec)}
}

// candidate builds a candidate child the way the renderer does: a
// -nmt-c<h6> name, the managed-by label and enableDefaultDeny false.
func candidate(t *testing.T, ns, name, spec string) *render.Child {
	t.Helper()
	o := cnp(t, ns, name, spec)
	o.SetLabels(map[string]string{v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue})
	_ = unstructured.SetNestedMap(o.Object, map[string]any{"ingress": false, "egress": false}, "spec", "enableDefaultDeny")
	return &render.Child{Role: v1alpha1.RoleCandidate, Object: o}
}

func liveOf(objs ...*unstructured.Unstructured) Policies { return Policies{Cilium: objs} }

func mustAnalyze(t *testing.T, in AnalyzeInput) *Analysis {
	t.Helper()
	if in.Endpoints == nil {
		in.Endpoints = analyzeEPs
	}
	if in.Config == (Config{}) {
		in.Config = analyzeCfg
	}
	a, err := Analyze(in)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func findingCodes(a *Analysis) []findings.Code {
	var out []findings.Code
	for _, f := range a.Findings {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

func flipStrings(fs []Flip) []string {
	var out []string
	for _, f := range fs {
		s := f.Endpoint.Namespace + "/" + f.Endpoint.Name + " " + string(f.Direction)
		if f.After {
			s += " on"
		} else {
			s += " off"
		}
		out = append(out, s)
	}
	return out
}

const (
	apiIngressFromWeb = `{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "8080", protocol: TCP}]}]}]}`
	apiHTTPFromWeb    = `{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}], toPorts: [{ports: [{port: "80", protocol: TCP}], rules: {http: [{method: GET}]}}]}]}`
)

func TestAnalyzeFirstPolicy(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api",
		`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}], egress: [{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "5432", protocol: TCP}]}]}]}`)}})
	if got, want := flipStrings(a.Flips), []string{"shop/api-1 ingress on", "shop/api-1 egress on"}; !slices.Equal(got, want) {
		t.Fatalf("flips = %q, want %q", got, want)
	}
	if got, want := findingCodes(a), []findings.Code{findings.CNP001, findings.CNP002}; !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	f := a.Findings[0]
	if f.Observed.Kind != "CiliumNetworkPolicy" || f.Observed.Namespace != "shop" || f.Observed.Name != "api" ||
		f.Observed.Detail != "2 endpoint-directions turn default-deny (ingress 1, egress 1)" {
		t.Fatalf("CNP-001 = %+v", f)
	}
	if len(a.Before) != 4 || len(a.After) != 4 || a.Before[0].IngressDefaultDeny || !a.After[0].IngressDefaultDeny {
		t.Fatalf("states: before %+v after %+v", a.Before, a.After)
	}
}

func TestAnalyzeEgressWithDNSAllowHasNoCNP002(t *testing.T) {
	for name, egress := range map[string]string{
		"UDP 53 to kube-dns":   `[{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]`,
		"ANY 53 to every peer": `[{toPorts: [{ports: [{port: "53", protocol: ANY}]}]}]`,
		"L3 only to cluster":   `[{toEntities: [cluster]}]`,
	} {
		a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", `{endpointSelector: {matchLabels: {app: api}}, egress: `+egress+`}`)}})
		if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.CNP001}) {
			t.Errorf("%s: findings = %v, want only CNP-001", name, got)
		}
	}
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api",
		`{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]}`)}})
	if !slices.Contains(findingCodes(a), findings.CNP002) {
		t.Fatal("port 53 to a peer that is not kube-dns is not a DNS allow")
	}
}

func TestAnalyzeDenyOnlyFlip(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api",
		`{endpointSelector: {matchLabels: {app: api}}, ingressDeny: [{fromEntities: [world]}]}`)}})
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.CNP001, findings.CNP007}) {
		t.Fatalf("findings = %v", got)
	}
}

func TestAnalyzeUpdateWithTheSameSelectorHasNoFlips(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{
		Live:    liveOf(live),
		Replace: []*unstructured.Unstructured{live},
		Add: []*render.Child{primary(t, "shop", "api",
			`{endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}, {matchLabels: {app: db}}]}]}`)},
	})
	if len(a.Flips) != 0 || len(a.Findings) != 0 {
		t.Fatalf("flips %q findings %v", flipStrings(a.Flips), findingCodes(a))
	}
}

func TestAnalyzeSelectorAddsFlipNewEndpoints(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{
		Live:    liveOf(live),
		Replace: []*unstructured.Unstructured{live},
		Add: []*render.Child{primary(t, "shop", "api",
			`{endpointSelector: {matchExpressions: [{key: app, operator: In, values: [api, db]}]}, ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]}`)},
	})
	if got := flipStrings(a.Flips); !slices.Equal(got, []string{"shop/db-1 ingress on"}) {
		t.Fatalf("flips = %q", got)
	}
	if !slices.Contains(findingCodes(a), findings.CNP001) {
		t.Fatal("a selector that picks up endpoints needs CNP-001")
	}
}

func TestAnalyzeRemovalFlipsBack(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Replace: []*unstructured.Unstructured{live}})
	if got := flipStrings(a.Flips); !slices.Equal(got, []string{"shop/api-1 ingress off"}) {
		t.Fatalf("flips = %q", got)
	}
	if len(a.Findings) != 0 {
		t.Fatalf("a removal needs no consent from check: %v", findingCodes(a))
	}
}

func TestAnalyzeReplaceMatchesKindNamespaceAndName(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	other := cnp(t, "blog", "api", apiIngressFromWeb)
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Replace: []*unstructured.Unstructured{other}})
	if len(a.Flips) != 0 {
		t.Fatalf("replacing blog/api must not remove shop/api: %q", flipStrings(a.Flips))
	}
}

func TestAnalyzeTieredPoliciesCannotEvaluate(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{
		TieredPoliciesPresent: true,
		Add:                   []*render.Child{primary(t, "shop", "api", apiIngressFromWeb)},
	})
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.EVAL001}) || len(a.Flips) != 0 {
		t.Fatalf("findings %v flips %q", got, flipStrings(a.Flips))
	}
	if findings.ExitCode(a.Findings, findings.FailOnBlocking) != 3 {
		t.Fatal("EVAL-001 must exit 3")
	}
}

func TestAnalyzeShadowUnsafe(t *testing.T) {
	cfg := analyzeCfg
	cfg.NonDefaultDenyPolicies = false
	a := mustAnalyze(t, AnalyzeInput{Config: cfg, Add: []*render.Child{candidate(t, "shop", "api-nmt-c0a1b2c", apiIngressFromWeb)}})
	if !slices.Contains(findingCodes(a), findings.CNP012) {
		t.Fatalf("findings = %v, want CNP-012", findingCodes(a))
	}
}

func TestAnalyzeProtected(t *testing.T) {
	protected := []string{"kube-system", "nomothetes-system"}
	cases := []struct {
		name  string
		child *render.Child
		want  bool
	}{
		{"CNP in a protected namespace", primary(t, "kube-system", "x", `{endpointSelector: {}, ingress: [{}]}`), true},
		{"CNP elsewhere", primary(t, "shop", "x", `{endpointSelector: {}, ingress: [{}]}`), false},
		{"CCNP selecting every namespace", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x", `{endpointSelector: {}, ingress: [{}]}`)}, true},
		{"CCNP excluding protected namespaces", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x",
			`{endpointSelector: {matchExpressions: [{key: k8s:io.kubernetes.pod.namespace, operator: NotIn, values: [kube-system, nomothetes-system]}]}, ingress: [{}]}`)}, false},
		{"CCNP limited to one namespace", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x",
			`{endpointSelector: {matchLabels: {io.kubernetes.pod.namespace: shop}}, ingress: [{}]}`)}, false},
		{"CCNP excluding only one protected namespace", &render.Child{Role: v1alpha1.RolePrimary, Object: ccnp(t, "x",
			`{endpointSelector: {matchExpressions: [{key: io.kubernetes.pod.namespace, operator: NotIn, values: [kube-system]}]}, ingress: [{}]}`)}, true},
	}
	for _, c := range cases {
		a := mustAnalyze(t, AnalyzeInput{ProtectedNamespaces: protected, Add: []*render.Child{c.child}})
		if got := slices.Contains(findingCodes(a), findings.CNP003); got != c.want {
			t.Errorf("%s: CNP-003 = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAnalyzeChildTheAgentRefuses(t *testing.T) {
	a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", `{endpointSelector: {}, ingress: []}`)}})
	if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.SPEC002}) {
		t.Fatalf("findings = %v", got)
	}
	if !strings.Contains(a.Findings[0].Observed.Detail, "at least one of") {
		t.Fatalf("detail = %q", a.Findings[0].Observed.Detail)
	}
}

func TestAnalyzeRejectsMalformedInput(t *testing.T) {
	if _, err := Analyze(AnalyzeInput{Add: []*render.Child{nil}}); err == nil {
		t.Fatal("a nil child must be an error")
	}
	cm := obj(t, `{apiVersion: v1, kind: ConfigMap, metadata: {name: x, namespace: shop}}`)
	if _, err := Analyze(AnalyzeInput{Live: liveOf(cm)}); err == nil {
		t.Fatal("a ConfigMap in Live must be an error")
	}
}

func TestCoversDNS(t *testing.T) {
	cases := []struct {
		p    portProto
		want bool
	}{
		{portProto{port: "53", protocol: "UDP"}, true},
		{portProto{port: "53", protocol: "ANY"}, true},
		{portProto{port: "53", protocol: "TCP"}, false},
		{portProto{port: "1", endPort: 1024, protocol: "UDP"}, true},
		{everyPort, true},
		{portProto{port: "dns-udp", protocol: "UDP"}, true},
		{portProto{port: "http", protocol: "ANY"}, false},
	}
	for _, c := range cases {
		if got := coversDNS(c.p); got != c.want {
			t.Errorf("coversDNS(%+v) = %v", c.p, got)
		}
	}
}
