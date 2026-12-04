package render

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// Cilium redirects a port to a proxy only for a non-empty http, kafka or dns
// list, or a non-empty l7proto (createL4Filter in pkg/policy/l4.go). Every
// other entry is forwarded at L4, so a first-policy candidate leaves it as
// written and records no Change. Port 4002 holds an l7 list without l7proto:
// Cilium picks no parser for it (and its validation rejects the rule), so the
// candidate keeps it as written too.
func TestShadowCiliumFirstPolicyLeavesEmptyL7Alone(t *testing.T) {
	const content = `{"spec":{"endpointSelector":{},
		"ingress":[{"toPorts":[
			{"ports":[{"port":"80","protocol":"TCP"}],"rules":{"http":[]}},
			{"ports":[{"port":"81","protocol":"TCP"}],"rules":{"http":null}},
			{"ports":[{"port":"9092","protocol":"TCP"}],"rules":{"kafka":[]}},
			{"ports":[{"port":"4000","protocol":"TCP"}],"rules":{"l7proto":"","l7":[]}},
			{"ports":[{"port":"4001","protocol":"TCP"}],"rules":{"l7proto":null}},
			{"ports":[{"port":"4002","protocol":"TCP"}],"rules":{"l7":[{"cmd":"READ"}]}}]}],
		"egress":[{"toEndpoints":[{}],"toPorts":[
			{"ports":[{"port":"53","protocol":"ANY"}],"rules":{"dns":[]}},
			{"ports":[{"port":"53","protocol":"UDP"}],"rules":{"dns":null}}]}]}}`
	in := cnpInput(t, v1alpha1.RoleCandidate, content)
	changes, err := shadowCilium(in, mpOwner, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("changes = %+v, want none", changes)
	}
	want := obj(t, content)
	wantSpec := want["spec"].(map[string]any)
	wantSpec["enableDefaultDeny"] = map[string]any{"ingress": false, "egress": false}
	wantSpec["log"] = map[string]any{"value": "nmt:c:6f1c2a7e"}
	if !reflect.DeepEqual(in.obj, want) {
		got, _ := json.Marshal(in.obj)
		t.Fatalf("shadow =\n%s", got)
	}
}

func TestShadowCiliumFirstPolicyStillReducesNonEmptyL7(t *testing.T) {
	in := cnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"endpointSelector":{},
		"ingress":[{"toPorts":[
			{"ports":[{"port":"80","protocol":"TCP"}],"rules":{"http":[{"method":"GET"}]}},
			{"ports":[{"port":"4000","protocol":"TCP"}],"rules":{"l7proto":"r2d2"}}]}],
		"egress":[{"toEndpoints":[{}],"toPorts":[
			{"ports":[{"port":"53","protocol":"ANY"}],"rules":{"dns":[{"matchName":"a.example"}]}}]}]}}`)
	changes, err := shadowCilium(in, mpOwner, true)
	if err != nil {
		t.Fatal(err)
	}
	want := obj(t, `{"spec":{"endpointSelector":{},
		"enableDefaultDeny":{"ingress":false,"egress":false},
		"log":{"value":"nmt:c:6f1c2a7e"},
		"ingress":[{"toPorts":[
			{"ports":[{"port":"80","protocol":"TCP"}]},
			{"ports":[{"port":"4000","protocol":"TCP"}]}]}],
		"egress":[{"toEndpoints":[{}],"toPorts":[
			{"ports":[{"port":"53","protocol":"ANY"}],"rules":{"dns":[{"matchPattern":"*"}]}}]}]}}`)
	if !reflect.DeepEqual(in.obj, want) {
		got, _ := json.Marshal(in.obj)
		t.Fatalf("shadow =\n%s", got)
	}
	wantChanges := []Change{
		{Kind: ChangeL7Removed, Path: "spec.ingress[0].toPorts[0].rules", Detail: "http"},
		{Kind: ChangeL7Removed, Path: "spec.ingress[0].toPorts[1].rules", Detail: "l7proto"},
		{Kind: ChangeDNSWidened, Path: "spec.egress[0].toPorts[0].rules.dns"},
	}
	if !reflect.DeepEqual(changes, wantChanges) {
		t.Fatalf("changes =\n%+v\nwant\n%+v", changes, wantChanges)
	}
}

// Every Cilium agent rejects a rule whose ingress, ingressDeny, egress and
// egressDeny lists are all empty (Rule.Sanitize) and drops the whole policy,
// although the CRD admits it. Render refuses such a rule in either embedded
// object instead of giving the candidate a rule list the author's object does
// not have: otherwise the candidate would be enforced and the primary, after
// promotion, would not.
func TestRenderEmptyDenyOnlyRuleRefused(t *testing.T) {
	const emptyDeny = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},
		"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"ingressDeny":[]}}`
	const helmLike = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},
		"specs":[{"endpointSelector":{"matchLabels":{"app":"api"}},"ingress":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}]}]},
		{"endpointSelector":{"matchLabels":{"app":"api"}},"ingressDeny":[]}]}`
	cases := []struct {
		name, resource, cand string
		path                 string
	}{
		{"first-policy candidate", "", emptyDeny, "spec.candidate.spec"},
		{"candidate with a primary", cnpL4, emptyDeny, "spec.candidate.spec"},
		{"first-policy candidate, second rule", "", helmLike, "spec.candidate.specs[1]"},
		{"primary", helmLike, cnpL4, "spec.resource.specs[1]"},
		{"primary only", emptyDeny, "", "spec.resource.spec"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := spec(c.resource, c.cand)
			for _, f := range []func() error{
				func() error { _, err := Render(mpOwner, s, Options{CiliumMinor: 20}); return err },
				func() error { _, err := CandidateChanges(mpOwner, s, Options{CiliumMinor: 20}); return err },
			} {
				var ise *InvalidSpecError
				if err := f(); !errors.As(err, &ise) || ise.Path != c.path {
					t.Fatalf("err = %v, want InvalidSpec at %s", err, c.path)
				}
			}
		})
	}
}
