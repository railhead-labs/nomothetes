package render

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

func TestShadowCiliumUpdateKeepsL7AndStripsDeny(t *testing.T) {
	in := cnpInput(t, v1alpha1.RoleCandidate, `{"spec":{
		"endpointSelector":{"matchLabels":{"app":"api"}},
		"enableDefaultDeny":{"ingress":true},
		"log":{"value":"author"},
		"ingress":[{"toPorts":[{"ports":[{"port":"80","protocol":"TCP"}],"rules":{"http":[{"method":"GET"}]}}]}],
		"ingressDeny":[{"fromEntities":["world"]}],
		"egressDeny":[{"toEntities":["world"]}]}}`)
	changes, err := shadowCilium(in, mpOwner, false)
	if err != nil {
		t.Fatal(err)
	}
	want := obj(t, `{"spec":{
		"endpointSelector":{"matchLabels":{"app":"api"}},
		"enableDefaultDeny":{"ingress":false,"egress":false},
		"log":{"value":"nmt:c:6f1c2a7e"},
		"ingress":[{"toPorts":[{"ports":[{"port":"80","protocol":"TCP"}],"rules":{"http":[{"method":"GET"}]}}]}],
		"egress":[{}]}}`)
	if !reflect.DeepEqual(in.obj, want) {
		got, _ := json.Marshal(in.obj)
		t.Fatalf("shadow =\n%s", got)
	}
	wantChanges := []Change{
		{Kind: ChangeDenyRemoved, Path: "spec.ingressDeny"},
		{Kind: ChangeDenyRemoved, Path: "spec.egressDeny"},
		{Kind: ChangeEmptyRuleAdded, Path: "spec.egress"},
	}
	if !reflect.DeepEqual(changes, wantChanges) {
		t.Fatalf("changes = %+v", changes)
	}
}

func TestShadowCiliumDenyOnlyWithDefaultDenyFalseStillGetsEmptyRule(t *testing.T) {
	in := cnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"endpointSelector":{},
		"enableDefaultDeny":{"ingress":false,"egress":false},
		"ingressDeny":[{"fromEntities":["world"]}]}}`)
	if _, err := shadowCilium(in, mpOwner, true); err != nil {
		t.Fatal(err)
	}
	spec := in.obj["spec"].(map[string]any)
	if !reflect.DeepEqual(spec["ingress"], []any{map[string]any{}}) {
		t.Fatalf("ingress = %v, want [{}] so the CRD still sees a rule list", spec["ingress"])
	}
	if _, ok := spec["egress"]; ok {
		t.Fatal("a direction without rules must stay without rules")
	}
}

func TestShadowCiliumEmptyDenyListIsDroppedWithoutAChange(t *testing.T) {
	in := cnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"endpointSelector":{},"ingress":[{}],"ingressDeny":[]}}`)
	changes, err := shadowCilium(in, mpOwner, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := in.obj["spec"].(map[string]any)["ingressDeny"]; ok || len(changes) != 0 {
		t.Fatalf("empty deny list: obj=%v changes=%v", in.obj, changes)
	}
}

func TestShadowCiliumFirstPolicyReducesL7(t *testing.T) {
	in := cnpInput(t, v1alpha1.RoleCandidate, `{"specs":[{
		"endpointSelector":{},
		"ingress":[{"toPorts":[
			{"ports":[{"port":"80","protocol":"TCP"}],"rules":{"http":[{"method":"GET"}]}},
			{"ports":[{"port":"9092","protocol":"TCP"}],"rules":{"kafka":[{"topic":"t"}]}},
			{"ports":[{"port":"443","protocol":"TCP"}],"serverNames":["a.example"],"terminatingTLS":{"secret":{"name":"s"}}}]}],
		"egress":[
			{"toEndpoints":[{}],"toPorts":[{"ports":[{"port":"53","protocol":"ANY"}],"rules":{"dns":[{"matchName":"a.example"}]}}]},
			{"toEndpoints":[{}],"toPorts":[{"ports":[{"port":"53","protocol":"ANY"}],"rules":{"dns":[{"matchPattern":"*"}]}}]},
			{"toFQDNs":[{"matchName":"a.example"}],"toPorts":[{"ports":[{"port":"8080"}],"listener":{"name":"l"}}]}]}]}`)
	changes, err := shadowCilium(in, mpOwner, true)
	if err != nil {
		t.Fatal(err)
	}
	want := obj(t, `{"specs":[{
		"endpointSelector":{},
		"enableDefaultDeny":{"ingress":false,"egress":false},
		"log":{"value":"nmt:c:6f1c2a7e"},
		"ingress":[{"toPorts":[
			{"ports":[{"port":"80","protocol":"TCP"}]},
			{"ports":[{"port":"9092","protocol":"TCP"}]},
			{"ports":[{"port":"443","protocol":"TCP"}]}]}],
		"egress":[
			{"toEndpoints":[{}],"toPorts":[{"ports":[{"port":"53","protocol":"ANY"}],"rules":{"dns":[{"matchPattern":"*"}]}}]},
			{"toEndpoints":[{}],"toPorts":[{"ports":[{"port":"53","protocol":"ANY"}],"rules":{"dns":[{"matchPattern":"*"}]}}]},
			{"toFQDNs":[{"matchName":"a.example"}],"toPorts":[{"ports":[{"port":"8080"}]}]}]}]}`)
	if !reflect.DeepEqual(in.obj, want) {
		got, _ := json.Marshal(in.obj)
		t.Fatalf("shadow =\n%s", got)
	}
	wantChanges := []Change{
		{Kind: ChangeL7Removed, Path: "specs[0].ingress[0].toPorts[0].rules", Detail: "http"},
		{Kind: ChangeL7Removed, Path: "specs[0].ingress[0].toPorts[1].rules", Detail: "kafka"},
		{Kind: ChangeProxyFieldRemoved, Path: "specs[0].ingress[0].toPorts[2].serverNames"},
		{Kind: ChangeProxyFieldRemoved, Path: "specs[0].ingress[0].toPorts[2].terminatingTLS"},
		{Kind: ChangeDNSWidened, Path: "specs[0].egress[0].toPorts[0].rules.dns"},
		{Kind: ChangeProxyFieldRemoved, Path: "specs[0].egress[2].toPorts[0].listener"},
	}
	if !reflect.DeepEqual(changes, wantChanges) {
		t.Fatalf("changes =\n%+v\nwant\n%+v", changes, wantChanges)
	}
}

func TestShadowCiliumWithoutOwnerUID(t *testing.T) {
	in := cnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"endpointSelector":{},"ingress":[{}]}}`)
	o := mpOwner
	o.UID = ""
	if _, err := shadowCilium(in, o, true); err != nil {
		t.Fatal(err)
	}
	if got := in.obj["spec"].(map[string]any)["log"]; !reflect.DeepEqual(got, map[string]any{"value": "nmt:c:"}) {
		t.Fatalf("log = %v", got)
	}
}

// DNS entries are alternatives: one exact {matchPattern: "*"} entry lets every
// name pass, whatever the other entries say.
func TestDNSAny(t *testing.T) {
	for s, want := range map[string]bool{
		`{"rules":{"dns":[{"matchPattern":"*"}]}}`:                           true,
		`{"rules":{"dns":[{"matchPattern":"*"},{"matchPattern":"*"}]}}`:      true,
		`{"rules":{"dns":[{"matchName":"a.example"},{"matchPattern":"*"}]}}`: true,
		`{"rules":{"dns":[{"matchPattern":"*.example"}]}}`:                   false,
		`{"rules":{"dns":[{"matchPattern":"*","matchName":"a"}]}}`:           false,
		`{"rules":{"dns":[]}}`:      false,
		`{"rules":{"http":[]}}`:     false,
		`{"ports":[{"port":"53"}]}`: false,
	} {
		if got := dnsAny(obj(t, s)); got != want {
			t.Errorf("dnsAny(%s) = %v", s, got)
		}
	}
}
