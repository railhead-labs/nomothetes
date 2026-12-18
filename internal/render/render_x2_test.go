package render

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// A CNP whose author left nulls the API server prunes: nodeSelector: null
// (accepted since X1), ingress: null beside a non-empty egress, and nulls in
// maps inside lists. icmps[].fields[].family is the Cilium CRDs' only
// defaulted field: the API server turns its null into IPv4.
const cnpWithNulls = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api","labels":{"team":"shop"}},
	"spec":{"endpointSelector":{"matchLabels":{"app":"api"},"matchExpressions":null},"nodeSelector":null,
	"description":null,"ingress":null,"ingressDeny":null,
	"egress":[
		{"toEndpoints":[{"matchLabels":{"app":"db"},"matchExpressions":null}],
		 "toPorts":[{"ports":[{"port":"5432","protocol":"TCP","endPort":null}],"rules":null}]},
		{"toEntities":["world"],"icmps":[{"fields":[{"type":8,"family":null}]}]}]},
	"specs":null}`

// A candidate CCNP with a null nodeSelector (accepted since X1).
const ccnpNullNodeSelector = `{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","metadata":{"name":"deny-world"},
	"spec":{"endpointSelector":{},"nodeSelector":null,"ingress":[{"fromEntities":["cluster"],"fromCIDR":null}],"egress":null}}`

// nullPaths returns the path of every null in v: map values and list items.
func nullPaths(v any, path string) []string {
	var out []string
	switch x := v.(type) {
	case nil:
		return []string{path}
	case map[string]any:
		for k, e := range x {
			out = append(out, nullPaths(e, path+"."+k)...)
		}
	case []any:
		for i, e := range x {
			out = append(out, nullPaths(e, path+"["+strconv.Itoa(i)+"]")...)
		}
	}
	slices.Sort(out)
	return out
}

// renderAll renders s for owner and returns every child, the probe included.
func renderAll(t *testing.T, owner Owner, s *v1alpha1.ManagedPolicySpec) []*Child {
	t.Helper()
	r, err := Render(owner, s, Options{CiliumMinor: 19})
	if err != nil {
		t.Fatal(err)
	}
	children := r.Children()
	if r.Primary != nil {
		probe, err := Probe(r.Primary)
		if err != nil {
			t.Fatal(err)
		}
		children = append(children, probe)
	}
	return children
}

func TestRenderedChildrenCarryNoNulls(t *testing.T) {
	cases := []struct {
		name     string
		owner    Owner
		spec     *v1alpha1.ManagedPolicySpec
		children int
	}{
		{"CNP primary and update candidate", mpOwner, spec(cnpWithNulls, cnpWithNulls), 3},
		{"CNP first-policy candidate", mpOwner, spec("", cnpWithNulls), 1},
		{"CCNP first-policy candidate", cmpOwner, spec("", ccnpNullNodeSelector), 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			children := renderAll(t, c.owner, c.spec)
			if len(children) != c.children {
				t.Fatalf("%d children, want %d", len(children), c.children)
			}
			for _, ch := range children {
				if p := nullPaths(ch.Object.Object, ""); len(p) != 0 {
					t.Errorf("%s: nulls at %v", ch.Role, p)
				}
				if h, _ := ContentHash(ch.Object); h != ch.RenderedHash {
					t.Errorf("%s: RenderedHash %s, ContentHash %s", ch.Role, ch.RenderedHash, h)
				}
			}
		})
	}
	// The nulls are gone and the rest stays: the primary of the first case.
	p := renderAll(t, mpOwner, spec(cnpWithNulls, ""))[0]
	want := obj(t, `{"endpointSelector":{"matchLabels":{"app":"api"}},
		"egress":[
			{"toEndpoints":[{"matchLabels":{"app":"db"}}],"toPorts":[{"ports":[{"port":"5432","protocol":"TCP"}]}]},
			{"toEntities":["world"],"icmps":[{"fields":[{"type":8}]}]}]}`)
	if !equalJSON(t, p.Object.Object["spec"], want) {
		got, _ := json.Marshal(p.Object.Object["spec"])
		t.Fatalf("primary spec =\n%s", got)
	}
	if _, ok := p.Object.Object["specs"]; ok {
		t.Fatal("a null specs must not reach the child")
	}
}

// A candidate CCNP with a null nodeSelector passes TestInvariants' checks:
// after dropNulls it has no nodeSelector key at all.
func TestCandidateCCNPWithNullNodeSelectorPassesInvariants(t *testing.T) {
	s := spec("", ccnpNullNodeSelector)
	r, err := Render(cmpOwner, s, Options{CiliumMinor: 19})
	if err != nil {
		t.Fatal(err)
	}
	author, err := s.CandidateObject()
	if err != nil {
		t.Fatal(err)
	}
	checkCommon(t, cmpOwner, r.Candidate)
	checkCandidate(t, cmpOwner, r.Candidate, author.Object, true)
	if _, ok := r.Candidate.Object.Object["spec"].(map[string]any)[fieldNodeSelector]; ok {
		t.Fatal("candidate keeps nodeSelector")
	}
}

// Render drops nulls from the children only: the ManagedPolicy's spec and its
// DesiredSpecHash stay as the author wrote them.
func TestRenderLeavesTheSpecNullsAlone(t *testing.T) {
	s := spec(cnpWithNulls, cnpWithNulls)
	resource := bytes.Clone(s.Resource.Raw)
	candidate := bytes.Clone(s.Candidate.Raw)
	before, err := DesiredSpecHash(s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Render(mpOwner, s, Options{CiliumMinor: 19}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.Resource.Raw, resource) || !bytes.Equal(s.Candidate.Raw, candidate) {
		t.Fatal("Render changed the spec")
	}
	if after, _ := DesiredSpecHash(s); after != before {
		t.Fatalf("DesiredSpecHash %s, was %s", after, before)
	}
	res, _ := s.ResourceObject()
	if v, ok := res.Object["spec"].(map[string]any)[fieldNodeSelector]; !ok || v != nil {
		t.Fatal("the embedded resource lost its null nodeSelector")
	}
}

// storedByAPIServer is a child as the API server stores and returns it, built
// independently of dropNulls: a JSON round trip, icmps[].fields[].family
// defaulted to IPv4 when absent or null (defaulting/algorithm.go), every other
// null map entry removed and null list items kept (prunenulls.go: the Cilium
// CRDs mark nothing nullable), and server-set metadata added.
func storedByAPIServer(t *testing.T, child map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(child)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]any
	if err := json.Unmarshal(b, &stored); err != nil {
		t.Fatal(err)
	}
	rules, err := rulesOf(stored, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		for _, dir := range []string{fieldIngress, fieldEgress, fieldIngressDeny, fieldEgressDeny} {
			entries, _ := mapList(r.m, dir, "")
			for _, e := range entries {
				icmps, _ := mapList(e, "icmps", "")
				for _, icmp := range icmps {
					fields, _ := mapList(icmp, "fields", "")
					for _, f := range fields {
						if f["family"] == nil {
							f["family"] = "IPv4"
						}
					}
				}
			}
		}
	}
	var prune func(v any)
	prune = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if e == nil {
					delete(x, k)
				} else {
					prune(e)
				}
			}
		case []any:
			for _, e := range x {
				prune(e)
			}
		}
	}
	prune(stored)
	md := stored["metadata"].(map[string]any)
	md["uid"] = "0b6c1f7e-0000-4000-8000-000000000003"
	md["resourceVersion"] = "4711"
	md["generation"] = int64(1)
	md["creationTimestamp"] = "2026-12-04T00:00:00Z"
	md["managedFields"] = []any{map[string]any{"manager": "nomothetes-operator", "operation": "Apply"}}
	return stored
}

func TestRenderedChildrenShowNoDriftAgainstTheStoredObject(t *testing.T) {
	children := append(renderAll(t, mpOwner, spec(cnpWithNulls, cnpWithNulls)),
		renderAll(t, cmpOwner, spec("", ccnpNullNodeSelector))...)
	for _, c := range children {
		if d := DiffPaths(c.Object.Object, storedByAPIServer(t, c.Object.Object)); len(d) != 0 {
			t.Errorf("%s %s: drift at %v", c.Object.GetKind(), c.Role, d)
		}
	}
	// What X2 prevents: a child that kept a null differs from the stored
	// object forever, at the null's path or at the list that holds it.
	primary := children[0]
	stored := storedByAPIServer(t, primary.Object.Object)
	kept := primary.Object.DeepCopy().Object
	keptSpec := kept["spec"].(map[string]any)
	keptSpec[fieldNodeSelector] = nil
	icmp := keptSpec[fieldEgress].([]any)[1].(map[string]any)["icmps"].([]any)[0].(map[string]any)
	icmp["fields"].([]any)[0].(map[string]any)["family"] = nil
	if d, want := DiffPaths(kept, stored), []string{"spec.egress", "spec.nodeSelector"}; !reflect.DeepEqual(d, want) {
		t.Fatalf("DiffPaths with kept nulls = %v, want %v", d, want)
	}
}

// dropNulls removes null map entries at every depth, including maps inside
// lists and lists inside lists, and keeps null list items, as prunenulls does.
func TestDropNulls(t *testing.T) {
	got := obj(t, `{"a":null,"b":{"c":null,"d":1,"e":{}},"f":[{"g":null,"h":[{"i":null}]},null,[{"j":null},null]],"k":[],"l":""}`)
	dropNulls(got)
	want := obj(t, `{"b":{"d":1,"e":{}},"f":[{"h":[{}]},null,[{},null]],"k":[],"l":""}`)
	if !reflect.DeepEqual(got, want) {
		b, _ := json.Marshal(got)
		t.Fatalf("dropNulls =\n%s", b)
	}
	dropNulls(nil) // a null value or a scalar is left alone
	dropNulls("x")
}
