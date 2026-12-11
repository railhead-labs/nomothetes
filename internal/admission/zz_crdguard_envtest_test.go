//go:build envtest

package admission

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

func TestGuardMatchesLiveObjects(t *testing.T) {
	ctx := context.Background()
	want, err := ExpectedObjects(testCfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range want {
		p := &admissionregistrationv1.ValidatingAdmissionPolicy{}
		b := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		if err := admin.Get(ctx, client.ObjectKey{Name: w.Policy.Name}, p); err != nil {
			t.Fatal(err)
		}
		if err := admin.Get(ctx, client.ObjectKey{Name: w.Binding.Name}, b); err != nil {
			t.Fatal(err)
		}
		// The API server's defaulting must not create a mismatch.
		if ms := Compare(w, p, b); len(ms) != 0 {
			t.Fatalf("%s: live objects differ from expected: %v", w.Policy.Name, ms)
		}
	}
	r, err := NewGuard(admin, testCfg).Check(ctx)
	if err != nil || r.State != nomoinfo.GuardGuarded {
		t.Fatalf("guard = %+v, %v", r, err)
	}
	// A configuration the cluster does not run is a mismatch.
	other := *testCfg
	other.AdmissionPolicy.BreakGlassGroups = []string{"someone-else"}
	r, err = NewGuard(admin, &other).Check(ctx)
	if err != nil || r.State != nomoinfo.GuardMissing || len(r.Mismatches) != 1 || r.Mismatches[0].String() != "nomothetes-children-guard: policy.celHash: differs" {
		t.Fatalf("guard with other config = %+v, %v", r, err)
	}
}

// TestZZCRDGuard runs last: it deletes the ClusterManagedPolicy CRD and reinstalls it.
func TestZZCRDGuard(t *testing.T) {
	ctx := context.Background()
	crd := func(name string) *apiextensionsv1.CustomResourceDefinition {
		c := &apiextensionsv1.CustomResourceDefinition{}
		c.Name = name
		return c
	}
	const mpCRD, cmpCRD = "managedpolicies.policy.nomothetes.io", "clustermanagedpolicies.policy.nomothetes.io"
	if err := apiextensionsv1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c, err := client.New(adminCfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	const msg = "annotate it policy.nomothetes.io/allow-delete=true first"
	mustDeny(t, c.Delete(ctx, crd(cmpCRD)), PolicyCRDGuard, msg)

	// DeleteCollection items carry request.name "", so the guard reads oldObject.
	live := crd(mpCRD)
	get(t, live)
	live.Labels = map[string]string{"nomothetes.io/test": "crd-guard"}
	mustAllow(t, c.Update(ctx, live))
	mustDeny(t, c.DeleteAllOf(ctx, &apiextensionsv1.CustomResourceDefinition{}, client.MatchingLabels{"nomothetes.io/test": "crd-guard"}),
		PolicyCRDGuard, msg)

	// Other CRDs are not guarded.
	tp := crd("tracingpolicies.cilium.io")
	mustAllow(t, c.Delete(ctx, tp, client.DryRunAll))

	// With the annotation the delete is admitted. Reinstall the CRD afterwards.
	live = crd(cmpCRD)
	get(t, live)
	live.Annotations["policy.nomothetes.io/allow-delete"] = "true"
	mustAllow(t, c.Update(ctx, live))
	mustAllow(t, c.Delete(ctx, crd(cmpCRD)))
	// Only NotFound means deleted; any other error is polled again.
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := c.Get(ctx, client.ObjectKey{Name: cmpCRD}, crd(cmpCRD))
		if apierrors.IsNotFound(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("CRD not deleted (last result: %v)", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := envtest.InstallCRDs(adminCfg, envtest.CRDInstallOptions{
		Paths: []string{filepath.Join("..", "..", "config", "crd", "bases", "policy.nomothetes.io_clustermanagedpolicies.yaml")},
	}); err != nil {
		t.Fatal(err)
	}
}
