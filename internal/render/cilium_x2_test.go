package render

import (
	"errors"
	"fmt"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// l7Rule is a CNP or CCNP rule whose one egress toPorts entry holds rules.
func l7Rule(rules string) string {
	return `{"spec":{"endpointSelector":{},"egress":[{"toEndpoints":[{}],"toPorts":[{"ports":[{"port":"4000","protocol":"TCP"}],"rules":` + rules + `}]}]}}`
}

// On 1.18 and 1.19 an l7 list needs l7proto. Without the l7proto key (absent,
// or null, which the API server prunes) the CRD's rules oneOf matches no
// branch, so the API server rejects the object, whatever the list holds. With
// l7proto "" a non-empty l7 list fails L7Rules.sanitize in every agent and in
// the operator's validator. Both roles, both kinds.
func TestCheckCiliumRefusesL7WithoutL7Proto(t *testing.T) {
	const path = "spec.candidate.spec.egress[0].toPorts[0].rules.l7"
	for _, rules := range []string{
		`{"l7":[{}]}`,
		`{"l7":[]}`,
		`{"l7":[{"cmd":"READ"}],"l7proto":null}`,
		`{"l7":[],"l7proto":null}`,
		`{"l7":[{}],"l7proto":""}`,
		`{"l7":{}}`,
	} {
		for _, minor := range []int{18, 19} {
			for _, role := range []v1alpha1.ChildRole{v1alpha1.RolePrimary, v1alpha1.RoleCandidate} {
				for _, in := range []*input{cnpInput(t, role, l7Rule(rules)), ccnpInput(t, role, l7Rule(rules))} {
					err := checkCilium(in, Options{CiliumMinor: minor})
					var ise *InvalidSpecError
					if !errors.As(err, &ise) || ise.Path != path || ise.Message != msgL7WithoutL7Proto {
						t.Errorf("%s %s 1.%d %s: checkCilium = %v, want InvalidSpec at %s", in.kind.Kind, role, minor, rules, err, path)
					}
				}
			}
		}
	}
}

// Still accepted on 1.18 and 1.19: a non-empty l7proto, and an empty l7 list
// beside l7proto "" (the CRD sees the l7proto key, and PortRule.sanitize
// reaches L7Rules.sanitize only for rules that are not empty by length).
// A null l7 is pruned: the new refusal ignores it.
func TestCheckCiliumAcceptsL7WithL7Proto(t *testing.T) {
	for _, rules := range []string{
		`{"l7proto":"r2d2","l7":[{"cmd":"READ"}]}`,
		`{"l7proto":"r2d2","l7":[]}`,
		`{"l7proto":"r2d2"}`,
		`{"l7proto":"","l7":[]}`,
		`{"l7proto":"r2d2","l7":null}`,
	} {
		for _, minor := range []int{18, 19} {
			for _, role := range []v1alpha1.ChildRole{v1alpha1.RolePrimary, v1alpha1.RoleCandidate} {
				for _, in := range []*input{cnpInput(t, role, l7Rule(rules)), ccnpInput(t, role, l7Rule(rules))} {
					if err := checkCilium(in, Options{CiliumMinor: minor}); err != nil {
						t.Errorf("%s %s 1.%d %s: %v", in.kind.Kind, role, minor, rules, err)
					}
				}
			}
		}
	}
}

// On 1.20 and on an unknown minor the existing refusal still answers first,
// with its own message, at the key l7Type found.
func TestCheckCiliumL7On120Unchanged(t *testing.T) {
	cases := []struct {
		rules string
		key   string
	}{
		{`{"l7":[{}]}`, "l7"},
		{`{"l7":[]}`, "l7"},
		{`{"l7proto":"","l7":[{}]}`, "l7proto"},
		{`{"l7proto":"r2d2","l7":[{}]}`, "l7proto"},
	}
	for _, c := range cases {
		for _, minor := range []int{0, 20} {
			err := checkCilium(cnpInput(t, v1alpha1.RolePrimary, l7Rule(c.rules)), Options{CiliumMinor: minor})
			var ise *InvalidSpecError
			want := "spec.candidate.spec.egress[0].toPorts[0].rules." + c.key
			if !errors.As(err, &ise) || ise.Path != want || ise.Message != "Kafka, l7proto and l7 rules were removed in Cilium 1.20" {
				t.Errorf("minor %d %s: checkCilium = %v, want the 1.20 refusal at %s", minor, c.rules, err, want)
			}
		}
	}
}

// Render surfaces the refusal at the MP path, in either role.
func TestRenderRefusesL7WithoutL7Proto(t *testing.T) {
	const cnp = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},
		"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},
		"ingress":[{"fromEndpoints":[{}],"toPorts":[{"ports":[{"port":"4000","protocol":"TCP"}],"rules":{"l7":[{"cmd":"READ"}]}}]}]}}`
	for _, c := range []struct {
		spec *v1alpha1.ManagedPolicySpec
		path string
	}{
		{spec(cnp, ""), "spec.resource.spec.ingress[0].toPorts[0].rules.l7"},
		{spec(cnpL4, cnp), "spec.candidate.spec.ingress[0].toPorts[0].rules.l7"},
	} {
		_, err := Render(mpOwner, c.spec, Options{CiliumMinor: 18})
		var ise *InvalidSpecError
		if !errors.As(err, &ise) || ise.Path != c.path {
			t.Errorf("Render = %v, want InvalidSpec at %s", err, c.path)
		}
		if ise != nil && ise.Error() != fmt.Sprintf("%s: %s", c.path, msgL7WithoutL7Proto) {
			t.Errorf("Error() = %q", ise.Error())
		}
	}
}
