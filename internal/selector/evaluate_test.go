package selector

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

var (
	epAPI    = ep("shop", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop")
	epWeb    = ep("shop", "web-1", "k8s:app=web", "k8s:io.kubernetes.pod.namespace=shop")
	epBlog   = ep("blog", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=blog")
	epInit   = ep("shop", "new-1", "reserved:init")
	epHealth = ep("kube-system", "cilium-health-n1", "reserved:health")
)

func cnp(t *testing.T, ns, name, spec string) *unstructured.Unstructured {
	t.Helper()
	return obj(t, "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: "+name+", namespace: "+ns+"}, spec: "+spec+"}")
}

func ccnp(t *testing.T, name, spec string) *unstructured.Unstructured {
	t.Helper()
	return obj(t, "{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: "+name+"}, spec: "+spec+"}")
}

func knp(t *testing.T, ns, name, spec string) *unstructured.Unstructured {
	t.Helper()
	return obj(t, "{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: "+name+", namespace: "+ns+"}, spec: "+spec+"}")
}

// dd is a compact state: "ie" both, "i-" ingress only, "-e" egress only, "--" none.
func dd(s EndpointState) string {
	out := []byte("--")
	if s.IngressDefaultDeny {
		out[0] = 'i'
	}
	if s.EgressDefaultDeny {
		out[1] = 'e'
	}
	return string(out)
}

func TestEvaluate(t *testing.T) {
	eps := []Endpoint{epAPI, epWeb, epBlog, epInit, epHealth}
	cases := []struct {
		name string
		cfg  Config
		p    func(t *testing.T) Policies
		want []string // per endpoint, in eps order
	}{
		{"no policies: only init is default-deny", nddOn, func(t *testing.T) Policies { return Policies{} },
			[]string{"--", "--", "--", "ie", "--"}},
		{"CNP ingress on app=api in shop", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {matchLabels: {app: api}}, ingress: [{}]}`)}}
		}, []string{"i-", "--", "--", "ie", "--"}},
		{"CNP egress deny-only", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, egressDeny: [{toEntities: [world]}]}`)}}
		}, []string{"-e", "-e", "--", "ie", "--"}},
		{"shadow candidate flips nothing", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, ingress: [{}], egress: [{}], enableDefaultDeny: {ingress: false, egress: false}}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"shadow candidate enforces when the agent option is off", Config{K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, ingress: [{}], egress: [{}], enableDefaultDeny: {ingress: false, egress: false}}`)}}
		}, []string{"ie", "ie", "--", "ie", "--"}},
		{"CCNP empty selector selects every endpoint, health included", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{ccnp(t, "a", `{endpointSelector: {}, egress: [{}]}`)}}
		}, []string{"-e", "-e", "-e", "ie", "-e"}},
		{"CCNP nodeSelector selects no endpoint", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{ccnp(t, "a", `{nodeSelector: {}, ingress: [{}]}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"invalid live CNP is skipped", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, ingress: []}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"live CNP combining two peer kinds is skipped", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, egress: [{toEndpoints: [{}], toCIDR: [10.0.0.0/8]}]}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"live CNP with toPorts beside icmps is skipped", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{cnp(t, "shop", "a", `{endpointSelector: {}, ingress: [{toPorts: [{ports: [{port: "80"}]}], icmps: [{fields: [{type: 8}]}]}]}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"NetworkPolicy default types", Config{NonDefaultDenyPolicies: true, K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{NetworkPolicies: []*unstructured.Unstructured{knp(t, "shop", "n", `{podSelector: {matchLabels: {app: web}}}`)}}
		}, []string{"--", "i-", "--", "ie", "--"}},
		{"NetworkPolicy egress", Config{NonDefaultDenyPolicies: true, K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{NetworkPolicies: []*unstructured.Unstructured{knp(t, "blog", "n", `{podSelector: {}, policyTypes: [Egress]}`)}}
		}, []string{"--", "--", "-e", "ie", "--"}},
		{"invalid live NetworkPolicy is skipped", Config{NonDefaultDenyPolicies: true, K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{NetworkPolicies: []*unstructured.Unstructured{knp(t, "shop", "n", `{podSelector: {matchExpressions: [{key: app, operator: In}]}, policyTypes: [Ingress, Egress]}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"NetworkPolicy ignored when enable-k8s-networkpolicy is off", nddOn, func(t *testing.T) Policies {
			return Policies{NetworkPolicies: []*unstructured.Unstructured{knp(t, "shop", "n", `{podSelector: {}}`)}}
		}, []string{"--", "--", "--", "ie", "--"}},
		{"specs: OR of rules", nddOn, func(t *testing.T) Policies {
			return Policies{Cilium: []*unstructured.Unstructured{obj(t, `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: a, namespace: shop}
specs:
- {endpointSelector: {matchLabels: {app: api}}, ingress: [{}]}
- {endpointSelector: {matchLabels: {app: web}}, egress: [{}]}
`)}}
		}, []string{"i-", "-e", "--", "ie", "--"}},
		// Each endpoint is selected by two CNPs and a NetworkPolicy, each in
		// one direction. api-1 sees egress then ingress, web-1 ingress then
		// egress, and each NetworkPolicy adds nothing in the direction the
		// last CNP leaves off, so keeping the last write instead of OR-ing
		// fails here for either kind and either direction.
		{"OR across policies and kinds on one endpoint", Config{NonDefaultDenyPolicies: true, K8sNetworkPolicy: true}, func(t *testing.T) Policies {
			return Policies{
				Cilium: []*unstructured.Unstructured{
					cnp(t, "shop", "a", `{endpointSelector: {matchLabels: {app: api}}, egress: [{}]}`),
					cnp(t, "shop", "b", `{endpointSelector: {matchLabels: {app: api}}, ingress: [{}]}`),
					cnp(t, "shop", "c", `{endpointSelector: {matchLabels: {app: web}}, ingress: [{}]}`),
					cnp(t, "shop", "d", `{endpointSelector: {matchLabels: {app: web}}, egress: [{}]}`),
				},
				NetworkPolicies: []*unstructured.Unstructured{
					knp(t, "shop", "n", `{podSelector: {matchLabels: {app: api}}, policyTypes: [Ingress]}`),
					knp(t, "shop", "m", `{podSelector: {matchLabels: {app: web}}, policyTypes: [Egress]}`),
				},
			}
		}, []string{"ie", "ie", "--", "ie", "--"}},
	}
	for _, c := range cases {
		states, err := Evaluate(c.p(t), c.cfg, eps)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(states) != len(eps) {
			t.Errorf("%s: got %d states, want %d", c.name, len(states), len(eps))
			continue
		}
		for i, s := range states {
			if s.Endpoint.Namespace != eps[i].Namespace || s.Endpoint.Name != eps[i].Name || dd(s) != c.want[i] {
				t.Errorf("%s: %s/%s = %s, want %s", c.name, s.Endpoint.Namespace, s.Endpoint.Name, dd(s), c.want[i])
			}
		}
	}
}

func TestEvaluateInitLabelQuirk(t *testing.T) {
	// Cilium treats any label with the key "init" as an init endpoint.
	states, err := Evaluate(Policies{}, nddOn, []Endpoint{ep("shop", "x", "k8s:init=yes")})
	if err != nil || dd(states[0]) != "ie" {
		t.Fatalf("states = %+v, %v", states, err)
	}
}

func TestEvaluateRejectsOtherKinds(t *testing.T) {
	cm := obj(t, `{apiVersion: v1, kind: ConfigMap, metadata: {name: x, namespace: shop}}`)
	if _, err := Evaluate(Policies{Cilium: []*unstructured.Unstructured{cm}}, nddOn, nil); err == nil {
		t.Fatal("a ConfigMap in Policies.Cilium must be an error")
	}
	if _, err := Evaluate(Policies{NetworkPolicies: []*unstructured.Unstructured{cm}}, nddOn, nil); err == nil {
		t.Fatal("a ConfigMap in Policies.NetworkPolicies must be an error")
	}
}

func TestEvaluateRejectsNilObjects(t *testing.T) {
	if _, err := Evaluate(Policies{Cilium: []*unstructured.Unstructured{nil}}, nddOn, nil); err == nil {
		t.Fatal("a nil object in Policies.Cilium must be an error")
	}
	if _, err := Evaluate(Policies{NetworkPolicies: []*unstructured.Unstructured{nil}}, nddOn, nil); err == nil {
		t.Fatal("a nil object in Policies.NetworkPolicies must be an error")
	}
}
