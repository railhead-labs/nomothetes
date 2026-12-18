package render

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

func raw(s string) *runtime.RawExtension {
	if s == "" {
		return nil
	}
	return &runtime.RawExtension{Raw: []byte(s)}
}

func spec(resource, candidate string) *v1alpha1.ManagedPolicySpec {
	return &v1alpha1.ManagedPolicySpec{Resource: raw(resource), Candidate: raw(candidate)}
}

const (
	cnpL4 = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},
		"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},
		"ingress":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}],"toPorts":[{"ports":[{"port":"8080","protocol":"TCP"}]}]}]}}`
	cnpL4Wider = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},
		"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},
		"ingress":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}],"toPorts":[{"ports":[{"port":"8080","protocol":"TCP"},{"port":"8443","protocol":"TCP"}]}]}]}}`
	ccnpL4 = `{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","metadata":{"name":"deny-world"},
		"spec":{"endpointSelector":{},"ingress":[{"fromEntities":["cluster"]}]}}`
)

func TestRenderRolesAndNames(t *testing.T) {
	r, err := Render(mpOwner, spec(cnpL4, cnpL4Wider), Options{CiliumMinor: 20})
	if err != nil {
		t.Fatal(err)
	}
	if r.Owner != mpOwner || r.Primary == nil || r.Candidate == nil {
		t.Fatalf("Result = %+v", r)
	}
	if r.Primary.Role != v1alpha1.RolePrimary || r.Primary.Object.GetName() != "api" || r.Primary.Object.GetNamespace() != "shop" {
		t.Fatalf("primary = %s %s/%s", r.Primary.Role, r.Primary.Object.GetNamespace(), r.Primary.Object.GetName())
	}
	wantName, _ := CandidateName("api", r.Candidate.RenderedHash)
	if r.Candidate.Role != v1alpha1.RoleCandidate || r.Candidate.Object.GetName() != wantName {
		t.Fatalf("candidate = %s %s, want name %s", r.Candidate.Role, r.Candidate.Object.GetName(), wantName)
	}
	for _, c := range r.Children() {
		h, _ := ContentHash(c.Object)
		if c.RenderedHash != h {
			t.Errorf("%s: RenderedHash %s != ContentHash %s", c.Role, c.RenderedHash, h)
		}
	}
}

func TestRenderCandidateOnlyAndResourceOnly(t *testing.T) {
	r, err := Render(mpOwner, spec("", cnpL4), Options{})
	if err != nil || r.Primary != nil || r.Candidate == nil {
		t.Fatalf("candidate only = %+v, %v", r, err)
	}
	r, err = Render(cmpOwner, spec(ccnpL4, ""), Options{})
	if err != nil || r.Primary == nil || r.Candidate != nil {
		t.Fatalf("resource only = %+v, %v", r, err)
	}
	if r.Primary.Object.GetNamespace() != "" {
		t.Fatal("a CCNP child has no namespace")
	}
}

// One candidate child per content: the name changes with the candidate's
// content and only with it.
func TestCandidateNameFollowsCandidateContentOnly(t *testing.T) {
	name := func(resource, candidate string) string {
		t.Helper()
		r, err := Render(mpOwner, spec(resource, candidate), Options{})
		if err != nil {
			t.Fatal(err)
		}
		return r.Candidate.Object.GetName()
	}
	a := name(cnpL4, cnpL4Wider)
	if a != name(cnpL4, cnpL4Wider) {
		t.Fatal("rendering twice must give the same candidate name")
	}
	if a != name(cnpL4Wider, cnpL4Wider) {
		t.Fatal("a resource change must not rename an update's candidate")
	}
	if a == name(cnpL4, cnpL4) {
		t.Fatal("new candidate content must give a new candidate name")
	}
	if !strings.HasPrefix(a, "api-nmt-c") || len(a) != len("api-nmt-c")+6 {
		t.Fatalf("candidate name %q", a)
	}
	other := mpOwner
	other.UID = "00000000-0000-4000-8000-000000000009"
	r, err := Render(other, spec(cnpL4, cnpL4Wider), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Candidate.Object.GetName() == a {
		t.Fatal("the owner uid is in spec.log, so another owner gives another candidate name")
	}
}

// A first policy and an update render the same candidate content differently
// (L7 reduction), so they get different names.
func TestFirstPolicyAndUpdateCandidatesDiffer(t *testing.T) {
	l7 := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{},
		"ingress":[{"toPorts":[{"ports":[{"port":"80","protocol":"TCP"}],"rules":{"http":[{"method":"GET"}]}}]}]}}`
	first, err := Render(mpOwner, spec("", l7), Options{})
	if err != nil {
		t.Fatal(err)
	}
	update, err := Render(mpOwner, spec(cnpL4, l7), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if first.Candidate.Object.GetName() == update.Candidate.Object.GetName() {
		t.Fatal("first-policy and update candidates must differ")
	}
}

func TestRenderDoesNotChangeTheSpecAndIsDeterministic(t *testing.T) {
	s := spec(cnpL4, cnpL4Wider)
	before := append([]byte(nil), s.Resource.Raw...)
	beforeCand := append([]byte(nil), s.Candidate.Raw...)
	r1, err := Render(mpOwner, s, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Render(mpOwner, s, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, s.Resource.Raw) || !bytes.Equal(beforeCand, s.Candidate.Raw) {
		t.Fatal("Render changed the spec")
	}
	if !reflect.DeepEqual(r1, r2) {
		t.Fatal("Render is not deterministic")
	}
	// Change maps in place: children and results must not share them.
	r1.Primary.Object.Object["metadata"].(map[string]any)["labels"].(map[string]any)["changed"] = "yes"
	r1.Primary.Object.Object["spec"].(map[string]any)["changed"] = "yes"
	if r1.Candidate.Object.GetLabels()["changed"] == "yes" || r2.Primary.Object.GetLabels()["changed"] == "yes" {
		t.Fatal("labels maps are shared")
	}
	if _, shared := r1.Candidate.Object.Object["spec"].(map[string]any)["changed"]; shared {
		t.Fatal("spec maps are shared")
	}
}

func TestRenderEmbeddedNameMayBeEmpty(t *testing.T) {
	noName := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{},"ingress":[{}]}}`
	r, err := Render(mpOwner, spec(noName, ""), Options{})
	if err != nil || r.Primary.Object.GetName() != "api" {
		t.Fatalf("empty embedded name: %v %v", r, err)
	}
}

func TestRenderRefusals(t *testing.T) {
	cnp := func(specJSON string) string {
		return `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},"spec":` + specJSON + `}`
	}
	cases := []struct {
		name      string
		owner     Owner
		spec      *v1alpha1.ManagedPolicySpec
		minor     int
		wantPath  string
		wantInMsg string
	}{
		{"neither", mpOwner, spec("", ""), 20, "spec", "must be set"},
		{"not an object", mpOwner, spec(`{"spec":{}}`, ""), 20, "spec.resource", "not a valid object"},
		{"unknown kind", mpOwner, spec(`{"apiVersion":"apps/v1","kind":"Deployment"}`, ""), 20, "spec.resource.kind", "not an in-scope"},
		{"wrong version", mpOwner, spec(`{"apiVersion":"cilium.io/v2alpha1","kind":"CiliumNetworkPolicy"}`, ""), 20, "spec.resource.kind", "not an in-scope"},
		{"unserved kind", cmpOwner, spec(`{"apiVersion":"cilium.io/v1alpha1","kind":"TracingPolicy"}`, ""), 20, "spec.resource.kind", "milestone M4"},
		{"CCNP in an MP", mpOwner, spec("", ccnpL4), 20, "spec.candidate.kind", "ClusterManagedPolicy"},
		{"CNP in a CMP", cmpOwner, spec(cnpL4, ""), 20, "spec.resource.kind", "belong in a ManagedPolicy"},
		{"embedded name", mpOwner, spec(strings.Replace(cnpL4, `"name":"api"`, `"name":"other"`, 1), ""), 20, "spec.resource.metadata.name", "equal"},
		{"embedded namespace", mpOwner, spec(strings.Replace(cnpL4, `"name":"api"`, `"name":"api","namespace":"other"`, 1), ""), 20, "spec.resource.metadata.namespace", "namespace"},
		{"finalizers", mpOwner, spec("", strings.Replace(cnpL4, `"name":"api"`, `"name":"api","finalizers":["x"]`, 1)), 20, "spec.candidate.metadata.finalizers", "finalizers"},
		{"owner label too long", Owner{Kind: v1alpha1.KindManagedPolicy, Namespace: strings.Repeat("n", 32), Name: strings.Repeat("m", 31)}, spec(cnpL4, ""), 20, "metadata.name", "63"},
		{"no rules", mpOwner, spec(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"}}`, ""), 20, "spec.resource.spec", "at least one rule"},
		{"CNP nodeSelector", mpOwner, spec(cnp(`{"nodeSelector":{},"ingress":[{}]}`), ""), 20, "spec.resource.spec.nodeSelector", "every Cilium agent rejects it"},
		{"reserved log", mpOwner, spec(cnp(`{"endpointSelector":{},"ingress":[{}],"log":{"value":"nmt:x"}}`), ""), 20, "spec.resource.spec.log.value", "reserved"},
		{"Kafka on 1.20", mpOwner, spec("", cnp(`{"endpointSelector":{},"ingress":[{"toPorts":[{"rules":{"kafka":[{}]}}]}]}`)), 20, "spec.candidate.spec.ingress[0].toPorts[0].rules.kafka", "1.20"},
		{"two L7 types", mpOwner, spec("", cnp(`{"endpointSelector":{},"ingress":[{"toPorts":[{"rules":{"http":[],"dns":[]}}]}]}`)), 19, "spec.candidate.spec.ingress[0].toPorts[0].rules", "one L7 rule type"},
		{"candidate CCNP nodeSelector", cmpOwner, spec("", `{"apiVersion":"cilium.io/v2","kind":"CiliumClusterwideNetworkPolicy","spec":{"nodeSelector":{},"ingress":[{}]}}`), 20, "spec.candidate.spec.nodeSelector", "bpf_host"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Render(c.owner, c.spec, Options{CiliumMinor: c.minor})
			var ise *InvalidSpecError
			if !errors.As(err, &ise) {
				t.Fatalf("Render = %v, want an InvalidSpecError", err)
			}
			if ise.Path != c.wantPath || !strings.Contains(ise.Message, c.wantInMsg) {
				t.Fatalf("InvalidSpec = %q: %q, want path %q and a message containing %q", ise.Path, ise.Message, c.wantPath, c.wantInMsg)
			}
		})
	}
}

func TestRenderPlainErrors(t *testing.T) {
	if _, err := Render(mpOwner, nil, Options{}); err == nil || IsInvalidSpec(err) {
		t.Fatalf("nil spec = %v, want a plain error", err)
	}
	if _, err := Render(Owner{Kind: "Deployment", Name: "x"}, spec(cnpL4, ""), Options{}); err == nil || IsInvalidSpec(err) {
		t.Fatalf("bad owner = %v, want a plain error", err)
	}
}

func TestCandidateChanges(t *testing.T) {
	denyOnly := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","spec":{"endpointSelector":{},"ingressDeny":[{"fromEntities":["world"]}]}}`
	got, err := CandidateChanges(mpOwner, spec("", denyOnly), Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{{Kind: ChangeDenyRemoved, Path: "spec.ingressDeny"}, {Kind: ChangeEmptyRuleAdded, Path: "spec.ingress"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CandidateChanges = %+v", got)
	}
	if got, err := CandidateChanges(mpOwner, spec(cnpL4, ""), Options{}); err != nil || got != nil {
		t.Fatalf("no candidate = %v, %v", got, err)
	}
	if _, err := CandidateChanges(mpOwner, spec("", ""), Options{}); !IsInvalidSpec(err) {
		t.Fatalf("CandidateChanges must refuse what Render refuses: %v", err)
	}
}
