package render

import (
	"encoding/json"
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

// The CRD requires one of ingress, ingressDeny, egress or egressDeny to be
// present in every rule. A rule whose only rule lists are empty deny lists
// would lose them all, so it gets ingress "- {}", which allows nothing and,
// with enableDefaultDeny false, makes nothing default-deny.
func TestShadowCiliumEmptyDenyOnlyRuleKeepsARuleList(t *testing.T) {
	cases := []struct {
		content string
		path    string
	}{
		{`{"spec":{"endpointSelector":{},"ingressDeny":[]}}`, "spec"},
		{`{"spec":{"endpointSelector":{},"egressDeny":[]}}`, "spec"},
		{`{"spec":{"endpointSelector":{},"ingressDeny":[],"egressDeny":[]}}`, "spec"},
		{`{"spec":{"endpointSelector":{},"ingress":null,"egressDeny":[]}}`, "spec"},
		{`{"specs":[{"endpointSelector":{},"ingress":[{}]},{"endpointSelector":{},"egressDeny":[],"enableDefaultDeny":{"egress":false}}]}`, "specs[1]"},
	}
	for _, c := range cases {
		for _, first := range []bool{true, false} {
			in := cnpInput(t, v1alpha1.RoleCandidate, c.content)
			changes, err := shadowCilium(in, mpOwner, first)
			if err != nil {
				t.Fatal(err)
			}
			want := []Change{{Kind: ChangeEmptyRuleAdded, Path: c.path + ".ingress"}}
			if !reflect.DeepEqual(changes, want) {
				t.Errorf("%s first=%v: changes = %+v, want %+v", c.content, first, changes, want)
			}
			rules, err := rulesOf(in.obj, "")
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rules {
				if r.path != c.path {
					continue
				}
				if !reflect.DeepEqual(r.m[fieldIngress], []any{map[string]any{}}) {
					t.Errorf("%s first=%v: ingress = %v, want [{}]", c.content, first, r.m[fieldIngress])
				}
				for _, k := range []string{fieldEgress, fieldIngressDeny, fieldEgressDeny} {
					if _, ok := r.m[k]; ok {
						t.Errorf("%s first=%v: %s = %v, want absent", c.content, first, k, r.m[k])
					}
				}
				if edd := r.m[fieldEnableDefaultDeny]; !reflect.DeepEqual(edd, map[string]any{"ingress": false, "egress": false}) {
					t.Errorf("%s first=%v: enableDefaultDeny = %v", c.content, first, edd)
				}
			}
		}
	}
}

// A rule that has no rule list as written (or only a null one, which the API
// server prunes) is rejected by the CRD as the author wrote it. The candidate
// does not invent a rule list for it.
func TestShadowCiliumRuleWithoutRuleListGetsNone(t *testing.T) {
	for _, content := range []string{
		`{"spec":{"endpointSelector":{}}}`,
		`{"spec":{"endpointSelector":{},"ingressDeny":null}}`,
	} {
		in := cnpInput(t, v1alpha1.RoleCandidate, content)
		changes, err := shadowCilium(in, mpOwner, true)
		if err != nil {
			t.Fatal(err)
		}
		s := in.obj["spec"].(map[string]any)
		_, hasIngress := s[fieldIngress]
		_, hasEgress := s[fieldEgress]
		if len(changes) != 0 || hasIngress || hasEgress {
			t.Errorf("%s: changes=%+v spec=%v", content, changes, s)
		}
	}
}

// The whole pipeline, with and without a primary: the candidate child keeps a
// rule list and CandidateChanges reports the added rule.
func TestRenderEmptyDenyOnlyCandidate(t *testing.T) {
	const cand = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},
		"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"ingressDeny":[]}}`
	for _, resource := range []string{"", cnpL4} {
		s := spec(resource, cand)
		r, err := Render(mpOwner, s, Options{CiliumMinor: 20})
		if err != nil {
			t.Fatal(err)
		}
		got := r.Candidate.Object.Object["spec"].(map[string]any)
		if !reflect.DeepEqual(got[fieldIngress], []any{map[string]any{}}) {
			t.Fatalf("resource=%t: candidate spec = %v", resource != "", got)
		}
		changes, err := CandidateChanges(mpOwner, s, Options{CiliumMinor: 20})
		if err != nil {
			t.Fatal(err)
		}
		if want := []Change{{Kind: ChangeEmptyRuleAdded, Path: "spec.ingress"}}; !reflect.DeepEqual(changes, want) {
			t.Fatalf("resource=%t: changes = %+v", resource != "", changes)
		}
	}
}
