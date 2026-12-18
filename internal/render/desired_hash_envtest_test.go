//go:build envtest

package render

import (
	"context"
	"path/filepath"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// serverFile has what the API server might rewrite: embedded metadata with
// labels and an empty map, an integral number written as 8.0, and keys in
// no particular order.
const serverFile = `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: hash-roundtrip
  namespace: default
spec:
  drift: Report
  resource:
    kind: CiliumNetworkPolicy
    apiVersion: cilium.io/v2
    metadata:
      labels:
        team: web
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
        - icmps:
            - fields:
                - type: 8.0
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata:
      name: hash-roundtrip
      labels: {}
    spec:
      endpointSelector:
        matchLabels:
          app: api
      ingress:
        - toPorts:
            - ports:
                - port: "8080"
                  protocol: TCP
`

// The operator hashes the spec it reads from the API server; verify hashes the
// file, and apply the desired object it binds the --accept consents to. They
// must agree, or status would drop consents that apply wrote. The API server
// is started here, not in a TestMain, so this file cannot clash with M0.02's
// tests.
func TestDesiredSpecHashSurvivesTheAPIServer(t *testing.T) {
	env := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		// Start can fail after the control plane is up (for example when it
		// installs the CRDs), and it does not stop it then.
		_ = env.Stop()
		t.Fatalf("envtest start: %v", err)
	}
	t.Cleanup(func() {
		if err := env.Stop(); err != nil {
			t.Logf("envtest stop: %v", err)
		}
	})
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}

	mp := &v1alpha1.ManagedPolicy{}
	if err := yaml.UnmarshalStrict([]byte(serverFile), mp); err != nil {
		t.Fatal(err)
	}
	want := desiredHash(t, &mp.Spec)
	ctx := context.Background()
	if err := c.Create(ctx, mp); err != nil {
		t.Fatalf("create: %v", err)
	}
	live := &v1alpha1.ManagedPolicy{}
	if err := c.Get(ctx, client.ObjectKeyFromObject(mp), live); err != nil {
		t.Fatalf("get: %v", err)
	}
	if got := desiredHash(t, &live.Spec); got != want {
		t.Fatalf("hash after the API server = %s, want %s (the file's)\nresource: %s\ncandidate: %s",
			got, want, live.Spec.Resource.Raw, live.Spec.Candidate.Raw)
	}
}
