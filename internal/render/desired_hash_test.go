package render

import (
	"fmt"
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// cnpJSON is an embedded CiliumNetworkPolicy that allows ingress on port.
func cnpJSON(port string) *runtime.RawExtension {
	return &runtime.RawExtension{Raw: []byte(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},` +
		`"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"ingress":[{"toPorts":[{"ports":[{"port":"` + port + `","protocol":"TCP"}]}]}]}}`)}
}

func desiredHash(t *testing.T, s *v1alpha1.ManagedPolicySpec) string {
	t.Helper()
	h, err := DesiredSpecHash(s)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDesiredSpecHashCoversResourceAndCandidate(t *testing.T) {
	base := desiredHash(t, &v1alpha1.ManagedPolicySpec{Resource: cnpJSON("8080"), Candidate: cnpJSON("9090")})
	if !v1alpha1.IsSHA256Ref(base) {
		t.Fatalf("DesiredSpecHash = %q, want sha256:<hex>", base)
	}
	changed := map[string]*v1alpha1.ManagedPolicySpec{
		"resource changed":  {Resource: cnpJSON("8081"), Candidate: cnpJSON("9090")},
		"candidate changed": {Resource: cnpJSON("8080"), Candidate: cnpJSON("9091")},
		"candidate removed": {Resource: cnpJSON("8080")},
		"resource removed":  {Candidate: cnpJSON("9090")},
		"swapped":           {Resource: cnpJSON("9090"), Candidate: cnpJSON("8080")},
	}
	for name, s := range changed {
		if desiredHash(t, s) == base {
			t.Errorf("%s: the hash must change", name)
		}
	}
	// A promotion moves the same content from candidate to resource.
	candidateOnly := desiredHash(t, &v1alpha1.ManagedPolicySpec{Candidate: cnpJSON("8080")})
	if candidateOnly == desiredHash(t, &v1alpha1.ManagedPolicySpec{Resource: cnpJSON("8080")}) {
		t.Error("a promotion must change the hash")
	}
}

func TestDesiredSpecHashIgnoresWhatCiliumDoesNotEnforce(t *testing.T) {
	base := desiredHash(t, &v1alpha1.ManagedPolicySpec{Resource: cnpJSON("8080"), Candidate: cnpJSON("9090")})
	reordered := &runtime.RawExtension{Raw: []byte(`{"spec":{"ingress":[{"toPorts":[{"ports":[{"protocol":"TCP","port":"8080"}]}]}],` +
		`"endpointSelector":{"matchLabels":{"app":"api"}}},"metadata":{"labels":{"team":"web"}},"kind":"CiliumNetworkPolicy","apiVersion":"cilium.io/v2"}`)}
	same := map[string]*v1alpha1.ManagedPolicySpec{
		"drift and suspend":               {Resource: cnpJSON("8080"), Candidate: cnpJSON("9090"), Drift: v1alpha1.DriftReport, Suspend: true},
		"embedded metadata and key order": {Resource: reordered, Candidate: cnpJSON("9090")},
	}
	for name, s := range same {
		if got := desiredHash(t, s); got != base {
			t.Errorf("%s: hash = %s, want %s", name, got, base)
		}
	}
	// YAML decoding gives float64 and the API server int64 for the same number.
	icmp := func(typ string) *runtime.RawExtension {
		return &runtime.RawExtension{Raw: []byte(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy",` +
			`"spec":{"endpointSelector":{},"ingress":[{"icmps":[{"fields":[{"type":` + typ + `}]}]}]}}`)}
	}
	if desiredHash(t, &v1alpha1.ManagedPolicySpec{Candidate: icmp("8")}) != desiredHash(t, &v1alpha1.ManagedPolicySpec{Candidate: icmp("8.0")}) {
		t.Error("8 and 8.0 must hash alike")
	}
}

func TestDesiredSpecHashRejects(t *testing.T) {
	for name, s := range map[string]*v1alpha1.ManagedPolicySpec{
		"nil spec":   nil,
		"empty spec": {},
		"no kind":    {Resource: &runtime.RawExtension{Raw: []byte(`{"apiVersion":"cilium.io/v2","spec":{}}`)}},
		"not JSON":   {Candidate: &runtime.RawExtension{Raw: []byte(`{`)}},
	} {
		if _, err := DesiredSpecHash(s); err == nil {
			t.Errorf("%s: DesiredSpecHash should fail", name)
		}
	}
}

// mpFile is a policy file as a GitOps repository holds it. The first %s is
// one annotation line, the second the candidate's port.
const mpFile = `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: api
  namespace: shop
  annotations:
    %s
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
        - toPorts:
            - ports:
                - port: "%s"
                  protocol: TCP
`

func decodeMP(t *testing.T, annotationLine, port string) *v1alpha1.ManagedPolicy {
	t.Helper()
	mp := &v1alpha1.ManagedPolicy{}
	if err := yaml.UnmarshalStrict([]byte(fmt.Sprintf(mpFile, annotationLine, port)), mp); err != nil {
		t.Fatal(err)
	}
	return mp
}

func honoured(t *testing.T, mp *v1alpha1.ManagedPolicy) []findings.Consent {
	t.Helper()
	entries, err := findings.ParseConsentAnnotation(mp.Annotations[v1alpha1.AnnotationConsents])
	if err != nil {
		t.Fatal(err)
	}
	return findings.ConsentsFor(entries, desiredHash(t, &mp.Spec))
}

func TestConsentAnnotationLineBindsToTheFileSpec(t *testing.T) {
	// gitops write hashes the file as written for the line PR.md prints.
	before := decodeMP(t, "example.com/team: web", "8080")
	bound, err := findings.BindConsents([]findings.Consent{findings.ConsentNarrowing, findings.ConsentDenyL7}, desiredHash(t, &before.Spec))
	if err != nil {
		t.Fatal(err)
	}
	value := findings.FormatConsentAnnotation(bound)
	line := v1alpha1.AnnotationConsents + ": " + value // the line PR.md prints, unquoted

	// The human adds the line, and verify reads the file.
	withLine := decodeMP(t, line, "8080")
	if got := withLine.Annotations[v1alpha1.AnnotationConsents]; got != value {
		t.Fatalf("YAML changed the value: %q, want %q", got, value)
	}
	if got := honoured(t, withLine); !slices.Equal(got, []findings.Consent{findings.ConsentDenyL7, findings.ConsentNarrowing}) {
		t.Fatalf("honoured = %v, want [deny-l7 narrowing]", got)
	}

	// A later change keeps the line, but the candidate differs: nothing is honoured.
	if got := honoured(t, decodeMP(t, line, "9090")); got != nil {
		t.Fatalf("a kept consent must not approve a changed candidate: %v", got)
	}
}
