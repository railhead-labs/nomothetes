package render

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
)

// obj decodes JSON into a map, so tests can write Cilium content compactly.
func obj(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("bad test JSON %s: %v", s, err)
	}
	return m
}

func cnpInput(t *testing.T, role v1alpha1.ChildRole, content string) *input {
	return &input{kind: kinds.CiliumNetworkPolicy, obj: obj(t, content), base: "spec.candidate", role: role}
}

func ccnpInput(t *testing.T, role v1alpha1.ChildRole, content string) *input {
	return &input{kind: kinds.CiliumClusterwideNetworkPolicy, obj: obj(t, content), base: "spec.candidate", role: role}
}

func TestL7Type(t *testing.T) {
	cases := []struct {
		portRule string
		want     L7Type
		key      string
	}{
		{`{"ports":[{"port":"80"}]}`, L7None, ""},
		{`{"rules":{}}`, L7None, ""},
		{`{"rules":{"http":[{"method":"GET"}]}}`, L7HTTP, "http"},
		{`{"rules":{"http":[]}}`, L7HTTP, "http"},
		{`{"rules":{"kafka":[{"topic":"t"}]}}`, L7Kafka, "kafka"},
		{`{"rules":{"dns":[{"matchPattern":"*"}]}}`, L7DNS, "dns"},
		{`{"rules":{"l7proto":"r2d2","l7":[{"cmd":"READ"}]}}`, L7Proto, "l7proto"},
		{`{"rules":{"l7":[{"cmd":"READ"}]}}`, L7Proto, "l7"},
	}
	for _, c := range cases {
		got, key, err := l7Type(obj(t, c.portRule), "p")
		if err != nil || got != c.want || key != c.key {
			t.Errorf("l7Type(%s) = %q %q %v, want %q %q", c.portRule, got, key, err, c.want, c.key)
		}
	}
	_, _, err := l7Type(obj(t, `{"rules":{"http":[],"dns":[]}}`), "spec.egress[0].toPorts[0]")
	var ise *InvalidSpecError
	if !errors.As(err, &ise) || ise.Path != "spec.egress[0].toPorts[0].rules" {
		t.Fatalf("two L7 types = %v", err)
	}
	if _, _, err := l7Type(obj(t, `{"rules":[]}`), "p"); err == nil {
		t.Fatal("rules that is not an object must be InvalidSpec")
	}
}

func TestKafkaRemoved(t *testing.T) {
	for minor, want := range map[int]bool{0: true, 18: false, 19: false, 20: true, 21: true} {
		if kafkaRemoved(minor) != want {
			t.Errorf("kafkaRemoved(%d) = %v", minor, !want)
		}
	}
}

func TestCheckCiliumAccepts(t *testing.T) {
	ok := []*input{
		cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"ingress":[{"toPorts":[{"rules":{"http":[{}]}}]}],"ingressDeny":[{}]}}`),
		cnpInput(t, v1alpha1.RoleCandidate, `{"specs":[{"endpointSelector":{},"egress":[{"toPorts":[{"rules":{"dns":[{"matchName":"a.b"}]}}]}],"log":{"value":"mine"}}]}`),
		ccnpInput(t, v1alpha1.RolePrimary, `{"spec":{"nodeSelector":{},"ingress":[{}]}}`),
	}
	for i, in := range ok {
		if err := checkCilium(in, Options{CiliumMinor: 20}); err != nil {
			t.Errorf("case %d: %v", i, err)
		}
	}
	kafka := cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"ingress":[{"toPorts":[{"rules":{"kafka":[{}]}}]}]}}`)
	for _, minor := range []int{18, 19} {
		if err := checkCilium(kafka, Options{CiliumMinor: minor}); err != nil {
			t.Errorf("Kafka on 1.%d must pass: %v", minor, err)
		}
	}
}

func TestCheckCiliumRefusals(t *testing.T) {
	cases := []struct {
		name  string
		in    *input
		minor int
		path  string
	}{
		{"no spec or specs", cnpInput(t, v1alpha1.RolePrimary, `{"metadata":{"name":"api"}}`), 20, "spec.candidate.spec"},
		{"empty specs", cnpInput(t, v1alpha1.RoleCandidate, `{"specs":[]}`), 20, "spec.candidate.spec"},
		{"no selector", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"ingress":[{}]}}`), 20, "spec.candidate.spec"},
		{"null selector in specs", cnpInput(t, v1alpha1.RolePrimary, `{"specs":[{"endpointSelector":{},"ingress":[{}]},{"endpointSelector":null,"ingress":[{}]}]}`), 20, "spec.candidate.specs[1]"},
		{"matchExpressions not a list", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{"matchExpressions":"x"},"ingress":[{}]}}`), 20, "spec.candidate.spec.endpointSelector.matchExpressions"},
		{"CNP nodeSelector", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"nodeSelector":{},"ingress":[{}]}}`), 20, "spec.candidate.spec.nodeSelector"},
		{"CNP nodeSelector in specs", cnpInput(t, v1alpha1.RoleCandidate, `{"specs":[{"endpointSelector":{},"ingress":[{}]},{"nodeSelector":{},"ingress":[{}]}]}`), 20, "spec.candidate.specs[1].nodeSelector"},
		{"candidate CCNP nodeSelector", ccnpInput(t, v1alpha1.RoleCandidate, `{"spec":{"nodeSelector":{},"ingress":[{}]}}`), 20, "spec.candidate.spec.nodeSelector"},
		{"endpointSelector not an object", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":[]}}`), 20, "spec.candidate.spec.endpointSelector"},
		{"reserved log value", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"ingress":[{}],"log":{"value":"nmt:c:abc"}}}`), 20, "spec.candidate.spec.log.value"},
		{"ingress not a list", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"ingress":{}}}`), 20, "spec.candidate.spec.ingress"},
		{"deny not a list", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"egressDeny":"x"}}`), 20, "spec.candidate.spec.egressDeny"},
		{"toPorts not a list", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"egress":[{"toPorts":{}}]}}`), 20, "spec.candidate.spec.egress[0].toPorts"},
		{"two L7 types", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"egress":[{"toPorts":[{"rules":{"http":[],"kafka":[]}}]}]}}`), 19, "spec.candidate.spec.egress[0].toPorts[0].rules"},
		{"Kafka on 1.20", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"ingress":[{"toPorts":[{"rules":{"kafka":[{}]}}]}]}}`), 20, "spec.candidate.spec.ingress[0].toPorts[0].rules.kafka"},
		{"l7proto on unknown minor", cnpInput(t, v1alpha1.RolePrimary, `{"spec":{"endpointSelector":{},"ingress":[{"toPorts":[{"rules":{"l7proto":"r2d2"}}]}]}}`), 0, "spec.candidate.spec.ingress[0].toPorts[0].rules.l7proto"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkCilium(c.in, Options{CiliumMinor: c.minor})
			var ise *InvalidSpecError
			if !errors.As(err, &ise) || ise.Path != c.path {
				t.Fatalf("checkCilium = %v, want InvalidSpec at %s", err, c.path)
			}
		})
	}
}
