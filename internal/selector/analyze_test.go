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
	// With the option off, Rule.Sanitize forces the candidate's ingress to
	// default-deny, so it would flip api-1 if it counted. Candidates never
	// count toward default-deny.
	if len(a.Flips) != 0 {
		t.Fatalf("a candidate in Add must flip nothing: %q", flipStrings(a.Flips))
	}
	a = mustAnalyze(t, AnalyzeInput{Add: []*render.Child{candidate(t, "shop", "api-nmt-c0a1b2c", apiIngressFromWeb)}})
	if slices.Contains(findingCodes(a), findings.CNP012) || len(a.Flips) != 0 {
		t.Fatalf("enable-non-default-deny-policies true: findings = %v, flips = %q; want no CNP-012 and no flips", findingCodes(a), flipStrings(a.Flips))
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

// kubeDNSUDP53 is an egress allow to the kube-dns endpoint on UDP 53.
const kubeDNSUDP53 = `{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}`

// An endpoint selector reaches DNS only through a kube-dns endpoint it
// selects. A namespace key stops scoping, so the NotIn-only selectors here
// also match identities without a CiliumEndpoint (external in peers.go).
func TestAnalyzeDNSSelectorReachesOnlyKubeDNSEndpoints(t *testing.T) {
	cases := []struct {
		name   string
		egress string
		cnp002 bool
	}{
		{"NotIn-only selector that excludes kube-dns", `[{toEndpoints: [{matchExpressions: [{key: k8s-app, operator: NotIn, values: [kube-dns]}, {key: io.kubernetes.pod.namespace, operator: NotIn, values: [blog]}]}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]`, true},
		{"NotIn-only selector that selects kube-dns", `[{toEndpoints: [{matchExpressions: [{key: io.kubernetes.pod.namespace, operator: NotIn, values: [blog]}]}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]`, false},
		{"entity world", `[{toEntities: [world], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]`, false},
	}
	for _, c := range cases {
		a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", `{endpointSelector: {matchLabels: {app: api}}, egress: `+c.egress+`}`)}})
		if got := slices.Contains(findingCodes(a), findings.CNP002); got != c.cnp002 {
			t.Errorf("%s: CNP-002 = %v, want %v (findings %v)", c.name, got, c.cnp002, findingCodes(a))
		}
	}
}

// Deny rules take precedence over allow rules (Cilium 1.18.17
// pkg/policy/mapstate.go insertWithChanges), so a deny that covers UDP 53
// removes the DNS targets it reaches.
func TestAnalyzeDNSDeny(t *testing.T) {
	cases := []struct {
		name   string
		live   string // spec of a live CNP in shop, or ""
		spec   string
		cnp002 bool
	}{
		{"deny to cluster", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `], egressDeny: [{toEntities: [cluster]}]}`, true},
		{"deny to the kube-dns selector", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `], egressDeny: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}]}]}`, true},
		{"deny to kube-dns on UDP 53", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `], egressDeny: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}]}`, true},
		{"deny on UDP 53 to every peer", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `], egressDeny: [{toPorts: [{ports: [{port: "53", protocol: ANY}]}]}]}`, true},
		{"deny in another policy that does not turn egress default-deny", `{endpointSelector: {}, egressDeny: [{toEntities: [cluster]}], enableDefaultDeny: {egress: false}}`,
			`{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `]}`, true},
		{"allow and deny to world", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [{toEntities: [world], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}], egressDeny: [{toEntities: [world]}]}`, true},
		{"deny to world only", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `], egressDeny: [{toEntities: [world]}]}`, false},
		{"deny on TCP 443 only", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `], egressDeny: [{toEntities: [cluster], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]}`, false},
		{"deny to the kube-dns selector leaves an allow to world", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `, {toEntities: [world], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}], egressDeny: [{toEndpoints: [{matchLabels: {k8s-app: kube-dns, io.kubernetes.pod.namespace: kube-system}}]}]}`, false},
		{"deny with only fieldless icmps denies nothing", "", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `], egressDeny: [{toEntities: [cluster], icmps: [{}]}]}`, false},
	}
	for _, c := range cases {
		in := AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", c.spec)}}
		if c.live != "" {
			in.Live = liveOf(cnp(t, "shop", "deny-dns", c.live))
		}
		a := mustAnalyze(t, in)
		if !slices.Contains(findingCodes(a), findings.CNP001) {
			t.Errorf("%s: findings = %v, want an egress flip (CNP-001)", c.name, findingCodes(a))
		}
		if got := slices.Contains(findingCodes(a), findings.CNP002); got != c.cnp002 {
			t.Errorf("%s: CNP-002 = %v, want %v (findings %v)", c.name, got, c.cnp002, findingCodes(a))
		}
	}
}

// With endpoints listed but none labelled kube-dns, every allow on DNS
// reaches the outside target, which then stands for the resolver wherever it
// is, an endpoint included. A deny on DNS that selects any peer removes it.
func TestAnalyzeDNSDenyWithoutKubeDNSEndpoint(t *testing.T) {
	allowDB := `{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "53", protocol: UDP}]}]}`
	cases := []struct {
		name   string
		spec   string
		cnp002 bool
	}{
		{"allow to db on UDP 53", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + allowDB + `]}`, false},
		{"deny to the allowed endpoints", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + allowDB + `], egressDeny: [{toEndpoints: [{matchLabels: {app: db}}]}]}`, true},
		{"deny to every endpoint in the namespace", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + allowDB + `], egressDeny: [{toEndpoints: [{}]}]}`, true},
		{"deny to another endpoint", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + allowDB + `], egressDeny: [{toEndpoints: [{matchLabels: {app: web}}]}]}`, true},
		{"deny to a selector that selects no peer", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + allowDB + `], egressDeny: [{toEndpoints: [{matchLabels: {app: none}}]}]}`, false},
		{"deny on TCP 443 only", `{endpointSelector: {matchLabels: {app: api}}, egress: [` + allowDB + `], egressDeny: [{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "443", protocol: TCP}]}]}]}`, false},
	}
	for _, c := range cases {
		a := mustAnalyze(t, AnalyzeInput{Endpoints: []Endpoint{epAPI, epWeb, epDB}, Add: []*render.Child{primary(t, "shop", "api", c.spec)}})
		if !slices.Contains(findingCodes(a), findings.CNP001) {
			t.Errorf("%s: findings = %v, want an egress flip (CNP-001)", c.name, findingCodes(a))
		}
		if got := slices.Contains(findingCodes(a), findings.CNP002); got != c.cnp002 {
			t.Errorf("%s: CNP-002 = %v, want %v (findings %v)", c.name, got, c.cnp002, findingCodes(a))
		}
	}
}

// The DNS check counts the same policies as the toFQDNs check: candidates
// apply only while enable-non-default-deny-policies is true.
func TestAnalyzeDNSCandidatesFollowNonDefaultDeny(t *testing.T) {
	prim := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "5432", protocol: TCP}]}]}]}`
	cand := `{endpointSelector: {matchLabels: {app: api}}, egress: [` + kubeDNSUDP53 + `]}`
	for _, ndd := range []bool{true, false} {
		cfg := analyzeCfg
		cfg.NonDefaultDenyPolicies = ndd
		a := mustAnalyze(t, AnalyzeInput{Config: cfg, Add: []*render.Child{primary(t, "shop", "api", prim), candidate(t, "shop", "api-nmt-c0a1b2c", cand)}})
		if got := slices.Contains(findingCodes(a), findings.CNP002); got == ndd {
			t.Errorf("enable-non-default-deny-policies %v: CNP-002 = %v (findings %v)", ndd, got, findingCodes(a))
		}
		// With the setting false, Rule.Sanitize makes the live candidate
		// enforce, so api-1 is egress default-deny before the change, nothing
		// flips and CNP-002 cannot show whether its DNS allow counts.
		// TestAnalyzeFQDNCandidatesFollowNonDefaultDeny pins that case.
		live := candidate(t, "shop", "other-nmt-c0a1b2c", cand).Object
		a = mustAnalyze(t, AnalyzeInput{Config: cfg, Live: liveOf(live), Add: []*render.Child{primary(t, "shop", "api", prim)}})
		if got := slices.Contains(findingCodes(a), findings.CNP002); ndd && got {
			t.Errorf("enable-non-default-deny-policies true: a live candidate's DNS allow must count (findings %v)", findingCodes(a))
		}
	}
}

// A live candidate that the change removes through Replace (here the policy
// drops its candidate) is gone after the change, so its DNS allow does not
// count.
func TestAnalyzeDNSExcludesReplacedLiveCandidate(t *testing.T) {
	prim := `{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {app: db}}], toPorts: [{ports: [{port: "5432", protocol: TCP}]}]}]}`
	live := candidate(t, "shop", "api-nmt-c0a1b2c", `{endpointSelector: {matchLabels: {app: api}}, egress: [`+kubeDNSUDP53+`]}`).Object
	a := mustAnalyze(t, AnalyzeInput{Live: liveOf(live), Replace: []*unstructured.Unstructured{live}, Add: []*render.Child{primary(t, "shop", "api", prim)}})
	if got, want := flipStrings(a.Flips), []string{"shop/api-1 egress on"}; !slices.Equal(got, want) {
		t.Fatalf("flips = %q, want %q", got, want)
	}
	if got, want := findingCodes(a), []findings.Code{findings.CNP001, findings.CNP002}; !slices.Equal(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
}

func TestAnalyzeChildCombiningPeerKindsGetsSPEC002(t *testing.T) {
	for name, spec := range map[string]string{
		"toEndpoints with toCIDR": `{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{matchLabels: {app: db}}], toCIDR: [10.0.0.0/8]}]}`,
		"toPorts with icmps":      `{endpointSelector: {matchLabels: {app: api}}, egress: [{toEndpoints: [{}], toPorts: [{ports: [{port: "80"}]}], icmps: [{fields: [{type: 8}]}]}]}`,
	} {
		a := mustAnalyze(t, AnalyzeInput{Add: []*render.Child{primary(t, "shop", "api", spec)}})
		if got := findingCodes(a); !slices.Equal(got, []findings.Code{findings.SPEC002}) {
			t.Errorf("%s: findings = %v, want only SPEC-002", name, got)
		}
	}
}

func TestAnalyzeRejectsNilObjects(t *testing.T) {
	live := cnp(t, "shop", "api", apiIngressFromWeb)
	if _, err := Analyze(AnalyzeInput{Live: liveOf(live), Replace: []*unstructured.Unstructured{nil}}); err == nil {
		t.Fatal("a nil object in Replace must be an error")
	}
	if _, err := Analyze(AnalyzeInput{Live: Policies{Cilium: []*unstructured.Unstructured{nil}}}); err == nil {
		t.Fatal("a nil object in Live.Cilium must be an error")
	}
	if _, err := Analyze(AnalyzeInput{Live: Policies{NetworkPolicies: []*unstructured.Unstructured{nil}}}); err == nil {
		t.Fatal("a nil object in Live.NetworkPolicies must be an error")
	}
}
