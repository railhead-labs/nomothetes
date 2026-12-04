package render

import (
	"errors"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// A null nodeSelector is absent, as optMap and Probe treat it: the CRD gives
// nodeSelector no nullable and no default, so the API server prunes the null
// before Cilium reads the object (Helm often leaves "nodeSelector:" empty).
func TestCheckCiliumNullNodeSelectorIsAbsent(t *testing.T) {
	ok := []*input{
		cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"nodeSelector":null,"ingress":[{}]}}`),
		cnpInput(t, v1alpha1.RoleCandidate, `{"specs":[{"endpointSelector":{},"ingress":[{}]},{"endpointSelector":{"matchLabels":{"app":"api"}},"nodeSelector":null,"egress":[{}]}]}`),
		ccnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"nodeSelector":null,"ingress":[{}]}}`),
	}
	for i, in := range ok {
		if err := checkCilium(in, Options{CiliumMinor: 20}); err != nil {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestCheckCiliumNonNullNodeSelectorStillRefused(t *testing.T) {
	cases := []struct {
		name string
		in   *input
		path string
	}{
		{"CNP with both selectors", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"nodeSelector":{},"ingress":[{}]}}`), "spec.candidate.spec.nodeSelector"},
		{"CNP nodeSelector with labels", cnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"nodeSelector":{"matchLabels":{"role":"worker"}},"ingress":[{}]}}`), "spec.candidate.spec.nodeSelector"},
		{"candidate CCNP with both selectors", ccnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"endpointSelector":{},"nodeSelector":{},"ingress":[{}]}}`), "spec.candidate.spec.nodeSelector"},
		{"both selectors null", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":null,"nodeSelector":null,"ingress":[{}]}}`), "spec.candidate.spec"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkCilium(c.in, Options{CiliumMinor: 20})
			var ise *InvalidSpecError
			if !errors.As(err, &ise) || ise.Path != c.path {
				t.Fatalf("checkCilium = %v, want InvalidSpec at %s", err, c.path)
			}
		})
	}
}

// The whole pipeline: a primary and a candidate with a null nodeSelector
// render, and the probe makes the endpointSelector select nothing.
func TestRenderNullNodeSelector(t *testing.T) {
	const cnp = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},
		"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"nodeSelector":null,
		"ingress":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}]}]}}`
	r, err := Render(mpOwner, spec(cnp, cnp), Options{CiliumMinor: 20})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Probe(r.Primary)
	if err != nil {
		t.Fatal(err)
	}
	sel := p.Object.Object["spec"].(map[string]any)["endpointSelector"].(map[string]any)
	if exprs, _ := sel["matchExpressions"].([]any); len(exprs) != 2 {
		t.Fatalf("probe endpointSelector = %v", sel)
	}
	const ccnp = `{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","metadata":{"name":"deny-world"},
		"spec":{"endpointSelector":{},"nodeSelector":null,"ingress":[{"fromEntities":["cluster"]}]}}`
	if _, err := Render(cmpOwner, spec("", ccnp), Options{CiliumMinor: 20}); err != nil {
		t.Fatalf("candidate CCNP with a null nodeSelector: %v", err)
	}
}

// Rule.Sanitize in every agent (1.18.17 to 1.20.5) rejects a rule whose four
// rule lists are all empty, so checkCilium refuses it at the rule's path in
// either role. A null list is pruned by the API server, so it counts as empty.
func TestCheckCiliumRuleWithoutNonEmptyRuleListRefused(t *testing.T) {
	cases := []struct {
		content string
		path    string
	}{
		{`{"spec":{"endpointSelector":{}}}`, "spec.candidate.spec"},
		{`{"spec":{"endpointSelector":{},"ingressDeny":[]}}`, "spec.candidate.spec"},
		{`{"spec":{"endpointSelector":{},"egressDeny":[]}}`, "spec.candidate.spec"},
		{`{"spec":{"endpointSelector":{},"ingressDeny":[],"egressDeny":[]}}`, "spec.candidate.spec"},
		{`{"spec":{"endpointSelector":{},"ingress":[],"egress":[]}}`, "spec.candidate.spec"},
		{`{"spec":{"endpointSelector":{},"ingress":null,"egressDeny":[]}}`, "spec.candidate.spec"},
		{`{"spec":{"endpointSelector":{},"ingressDeny":null}}`, "spec.candidate.spec"},
		{`{"specs":[{"endpointSelector":{},"ingress":[{}]},{"endpointSelector":{},"egressDeny":[],"enableDefaultDeny":{"egress":false}}]}`, "spec.candidate.specs[1]"},
	}
	for _, c := range cases {
		for _, role := range []v1alpha1.ChildRole{v1alpha1.RolePrimary, v1alpha1.RoleCandidate} {
			for _, in := range []*input{cnpInput(t, role, c.content), ccnpInput(t, role, c.content)} {
				err := checkCilium(in, Options{CiliumMinor: 20})
				var ise *InvalidSpecError
				if !errors.As(err, &ise) || ise.Path != c.path {
					t.Errorf("%s %s %s: checkCilium = %v, want InvalidSpec at %s", in.kind.Kind, role, c.content, err, c.path)
				}
			}
		}
	}
}

// One entry in any of the four lists is enough, including "- {}".
func TestCheckCiliumOneNonEmptyRuleListAccepted(t *testing.T) {
	for _, content := range []string{
		`{"spec":{"endpointSelector":{},"ingress":[{}]}}`,
		`{"spec":{"endpointSelector":{},"egress":[{}],"ingress":[]}}`,
		`{"spec":{"endpointSelector":{},"ingressDeny":[{"fromEntities":["world"]}]}}`,
		`{"spec":{"endpointSelector":{},"egressDeny":[{"toEntities":["world"]}],"ingressDeny":[]}}`,
	} {
		for _, role := range []v1alpha1.ChildRole{v1alpha1.RolePrimary, v1alpha1.RoleCandidate} {
			for _, in := range []*input{cnpInput(t, role, content), ccnpInput(t, role, content)} {
				if err := checkCilium(in, Options{CiliumMinor: 20}); err != nil {
					t.Errorf("%s %s %s: %v", in.kind.Kind, role, content, err)
				}
			}
		}
	}
}
