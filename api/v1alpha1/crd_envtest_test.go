//go:build envtest

package v1alpha1

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

var k8s client.Client

func TestMain(m *testing.M) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest start:", err)
		_ = env.Stop()
		os.Exit(1)
	}
	scheme := runtime.NewScheme()
	if err := AddToScheme(scheme); err != nil {
		fmt.Fprintln(os.Stderr, "scheme:", err)
		_ = env.Stop()
		os.Exit(1)
	}
	k8s, err = client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		_ = env.Stop()
		os.Exit(1)
	}
	code := m.Run()
	if err := env.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "envtest stop:", err)
	}
	os.Exit(code)
}

func raw(t *testing.T, obj map[string]any) *runtime.RawExtension {
	t.Helper()
	if obj == nil {
		return nil
	}
	b, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return &runtime.RawExtension{Raw: b}
}

func policy(apiVersion, kind, name string) map[string]any {
	return map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   map[string]any{"name": name},
		"spec":       map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}},
	}
}

func cnp(name string) map[string]any { return policy("cilium.io/v2", "CiliumNetworkPolicy", name) }
func ccnp(name string) map[string]any {
	return policy("cilium.io/v2", "CiliumClusterwideNetworkPolicy", name)
}

func newMP(t *testing.T, name string, resource, candidate map[string]any) *ManagedPolicy {
	return &ManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec:       ManagedPolicySpec{Resource: raw(t, resource), Candidate: raw(t, candidate)},
	}
}

func newCMP(t *testing.T, name string, resource, candidate map[string]any) *ClusterManagedPolicy {
	return &ClusterManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       ManagedPolicySpec{Resource: raw(t, resource), Candidate: raw(t, candidate)},
	}
}

func expectInvalid(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an Invalid error containing %q, got nil", want)
	}
	if !apierrors.IsInvalid(err) {
		t.Fatalf("expected an Invalid error, got %v", err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err.Error(), want)
	}
}

func TestMPAcceptsCandidateOnlyCNPAndDefaultsDrift(t *testing.T) {
	mp := newMP(t, "cand-only", nil, cnp("cand-only"))
	if err := k8s.Create(context.Background(), mp); err != nil {
		t.Fatalf("create: %v", err)
	}
	if mp.Spec.Drift != DriftCorrect {
		t.Fatalf("drift = %q, want %q (CRD default)", mp.Spec.Drift, DriftCorrect)
	}
}

func TestMPAcceptsResourceAndCandidate(t *testing.T) {
	if err := k8s.Create(context.Background(), newMP(t, "update", cnp("update"), cnp("update"))); err != nil {
		t.Fatalf("create: %v", err)
	}
}

func TestMPAcceptsEmbeddedObjectWithoutName(t *testing.T) {
	obj := cnp("")
	obj["metadata"] = map[string]any{}
	if err := k8s.Create(context.Background(), newMP(t, "no-embedded-name", obj, nil)); err != nil {
		t.Fatalf("create: %v", err)
	}
}

func TestMPRejections(t *testing.T) {
	missingKind := cnp("missing-kind")
	delete(missingKind, "kind")
	badLabel := cnp("bad-label")
	badLabel["metadata"] = map[string]any{"name": "bad-label", "labels": map[string]any{"not a key": "x"}}
	genName := cnp("")
	genName["metadata"] = map[string]any{"generateName": "gen-"}

	cases := []struct {
		name      string
		mp        *ManagedPolicy
		wantError string
	}{
		{"neither", newMP(t, "neither", nil, nil), "spec.resource or spec.candidate must be set"},
		{"kind-mismatch", newMP(t, "kind-mismatch", cnp("kind-mismatch"), ccnp("kind-mismatch")), "must have the same apiVersion and kind"},
		{"ccnp", newMP(t, "ccnp", nil, ccnp("ccnp")), "belong in a ClusterManagedPolicy"},
		{"route", newMP(t, "route", policy("gateway.networking.k8s.io/v1", "HTTPRoute", "route"), nil), "not served until milestone M3"},
		{"tetragon", newMP(t, "tetragon", policy("cilium.io/v1alpha1", "TracingPolicyNamespaced", "tetragon"), nil), "not served until milestone M4"},
		{"deployment", newMP(t, "deployment", policy("apps/v1", "Deployment", "deployment"), nil), "accepts only apiVersion cilium.io/v2, kind CiliumNetworkPolicy"},
		{"wrong-version", newMP(t, "wrong-version", policy("cilium.io/v2alpha1", "CiliumNetworkPolicy", "wrong-version"), nil), "accepts only apiVersion cilium.io/v2, kind CiliumNetworkPolicy"},
		{"embedded-name", newMP(t, "embedded-name", cnp("other"), nil), "embedded metadata.name must be empty or equal metadata.name"},
		{"generate-name", newMP(t, "generate-name", genName, nil), "embedded metadata.generateName is not allowed"},
		{"reserved-infix", newMP(t, "a-nmt-b", cnp("a-nmt-b"), nil), "must not contain '-nmt-'"},
		{"dotted-name", newMP(t, "a.b", cnp("a.b"), nil), "must be a DNS-1123 label"},
		{"missing-kind", newMP(t, "missing-kind", missingKind, nil), "kind"},
		{"bad-embedded-label", newMP(t, "bad-label", badLabel, nil), "labels"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expectInvalid(t, k8s.Create(context.Background(), c.mp), c.wantError)
		})
	}
}

func TestMPRejectsUnknownDriftMode(t *testing.T) {
	mp := newMP(t, "bad-drift", cnp("bad-drift"), nil)
	mp.Spec.Drift = "Sometimes"
	expectInvalid(t, k8s.Create(context.Background(), mp), "spec.drift")
}

func TestCMPAcceptsCCNP(t *testing.T) {
	if err := k8s.Create(context.Background(), newCMP(t, "cluster-ok", ccnp("cluster-ok"), ccnp("cluster-ok"))); err != nil {
		t.Fatalf("create: %v", err)
	}
}

func TestCMPRejections(t *testing.T) {
	cases := []struct {
		name      string
		cmp       *ClusterManagedPolicy
		wantError string
	}{
		{"cnp", newCMP(t, "cnp", cnp("cnp"), nil), "belong in a ManagedPolicy"},
		{"tracing", newCMP(t, "tracing", policy("cilium.io/v1alpha1", "TracingPolicy", "tracing"), nil), "not served until milestone M4"},
		{"other", newCMP(t, "other", policy("v1", "ConfigMap", "other"), nil), "accepts only apiVersion cilium.io/v2, kind CiliumClusterwideNetworkPolicy"},
		{"neither", newCMP(t, "neither", nil, nil), "spec.resource or spec.candidate must be set"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			expectInvalid(t, k8s.Create(context.Background(), c.cmp), c.wantError)
		})
	}
}

func TestStatusIsASubresource(t *testing.T) {
	ctx := context.Background()
	mp := newMP(t, "status-sub", cnp("status-sub"), nil)
	if err := k8s.Create(ctx, mp); err != nil {
		t.Fatalf("create: %v", err)
	}
	mp.Status.ObservedGeneration = 7
	if err := k8s.Update(ctx, mp); err != nil {
		t.Fatalf("update: %v", err)
	}
	if mp.Status.ObservedGeneration != 0 {
		t.Fatalf("a main-resource update wrote status: observedGeneration = %d", mp.Status.ObservedGeneration)
	}
	mp.Status.ObservedGeneration = 7
	if err := k8s.Status().Update(ctx, mp); err != nil {
		t.Fatalf("status update: %v", err)
	}
	if mp.Status.ObservedGeneration != 7 {
		t.Fatalf("observedGeneration = %d, want 7", mp.Status.ObservedGeneration)
	}
}
