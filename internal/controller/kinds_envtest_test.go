//go:build envtest

package controller

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func getCMP(t *testing.T, name string) *v1alpha1.ClusterManagedPolicy {
	t.Helper()
	cmp := &v1alpha1.ClusterManagedPolicy{}
	if err := k8s.Get(context.Background(), types.NamespacedName{Name: name}, cmp); err != nil {
		t.Fatal(err)
	}
	return cmp
}

func waitCMPCondition(t *testing.T, name, condType string, status metav1.ConditionStatus, reason string) *v1alpha1.ClusterManagedPolicy {
	t.Helper()
	var cmp *v1alpha1.ClusterManagedPolicy
	eventually(t, waitShort, func() error {
		cmp = getCMP(t, name)
		c := condition(&v1alpha1.ManagedPolicy{Status: cmp.Status}, condType)
		if c == nil || c.ObservedGeneration != cmp.Generation || c.Status != status || c.Reason != reason {
			return errString("CMP " + condType + " = " + condString(c))
		}
		return nil
	})
	return cmp
}

func condString(c *metav1.Condition) string {
	if c == nil {
		return "<none>"
	}
	return string(c.Status) + " " + c.Reason + " (" + c.Message + ")"
}

// removeClusterPolicy deletes the CMP and its CCNP child (envtest runs no
// garbage collector), then the CCNP CRD, and waits until all are gone and the
// kind is no longer served: the state the suite starts in.
func removeClusterPolicy(t *testing.T, name string, crds envtest.CRDInstallOptions) {
	t.Helper()
	ctx := context.Background()
	if err := k8s.Delete(ctx, &v1alpha1.ClusterManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil && !isNotFound(err) {
		t.Fatalf("delete CMP: %v", err)
	}
	child := &unstructured.Unstructured{}
	child.SetGroupVersionKind(ciliumKinds[1])
	child.SetName(name)
	if err := k8s.Delete(ctx, child); err != nil && !isNotFound(err) && !meta.IsNoMatchError(err) {
		t.Fatalf("delete CCNP: %v", err)
	}
	eventually(t, waitShort, func() error {
		if err := k8s.Get(ctx, types.NamespacedName{Name: name}, &v1alpha1.ClusterManagedPolicy{}); !isNotFound(err) {
			return fmt.Errorf("CMP %s still exists (err=%v)", name, err)
		}
		if _, err := getCilium("", name); !isNotFound(err) && !meta.IsNoMatchError(err) {
			return fmt.Errorf("CCNP %s still exists (err=%v)", name, err)
		}
		return nil
	})
	if err := envtest.UninstallCRDs(restCfg, crds); err != nil {
		t.Fatalf("uninstall the CCNP CRD: %v", err)
	}
	checker := checkerFor(t, restCfg, testCfg)
	eventually(t, waitShort, func() error {
		err := k8s.Get(ctx, client.ObjectKey{Name: "ciliumclusterwidenetworkpolicies.cilium.io"}, &apiextensionsv1.CustomResourceDefinition{})
		if !isNotFound(err) {
			return fmt.Errorf("the CCNP CRD still exists (err=%v)", err)
		}
		if reason, _, err := checker.Check(ctx, kinds.CiliumClusterwideNetworkPolicy, ""); err != nil || reason != v1alpha1.ReasonKindNotServed {
			return fmt.Errorf("CCNP is still served: %q %v", reason, err)
		}
		return nil
	})
}

// The CCNP CRD is not installed when the suite starts. This test runs before
// any other CMP test and installs it. Its cleanup removes the CMP, its child
// and the CRD again, so the test can run again in the same process.
func TestClusterPolicyKindNotServedThenServed(t *testing.T) {
	crds := envtest.CRDInstallOptions{Paths: []string{filepath.Join("testdata", "crds-later")}, ErrorIfPathMissing: true}
	t.Cleanup(func() { removeClusterPolicy(t, "deny-world", crds) })
	cmp := &v1alpha1.ClusterManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-world"},
		Spec:       v1alpha1.ManagedPolicySpec{Resource: raw(t, embedded("CiliumClusterwideNetworkPolicy", "deny-world", cnpSpec("api")))},
	}
	if err := k8s.Create(context.Background(), cmp); err != nil {
		t.Fatal(err)
	}
	waitCMPCondition(t, "deny-world", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonKindNotServed)

	if _, err := envtest.InstallCRDs(restCfg, crds); err != nil {
		t.Fatal(err)
	}
	// No CCNP watch exists (the kind was not served at start-up), so the CMP
	// is retried on its next change or the resync.
	eventually(t, waitShort, func() error {
		c := getCMP(t, "deny-world")
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations["test.nomothetes.io/touch"] = time.Now().Format(time.RFC3339Nano)
		return k8s.Update(context.Background(), c)
	})
	cmp = waitCMPCondition(t, "deny-world", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

	child := mustGetCilium(t, "", "deny-world")
	if child.GetLabels()[v1alpha1.LabelOwner] != "deny-world" {
		t.Fatalf("CCNP owner label = %q, want the CMP name alone", child.GetLabels()[v1alpha1.LabelOwner])
	}
	if ref := metav1.GetControllerOf(child); ref == nil || ref.Kind != v1alpha1.KindClusterManagedPolicy || ref.UID != cmp.UID {
		t.Fatalf("CCNP ownerReference = %+v", ref)
	}
}

func checkerFor(t *testing.T, cfg *rest.Config, oc *opconfig.Config) *KindChecker {
	t.Helper()
	scheme, err := Scheme()
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	disc, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return NewKindChecker(disc, c, oc, 0)
}

func TestKindChecker(t *testing.T) {
	ctx := context.Background()
	admin := checkerFor(t, restCfg, opconfig.Default())
	if reason, msg, err := admin.Check(ctx, kinds.CiliumNetworkPolicy, "default"); err != nil || reason != "" {
		t.Fatalf("admin CNP = %q %q %v", reason, msg, err)
	}

	tp, ok := kinds.ByKind("TracingPolicy")
	if !ok {
		t.Fatal("kinds.ByKind does not know TracingPolicy")
	}
	if reason, _, _ := admin.Check(ctx, tp, ""); reason != v1alpha1.ReasonKindNotServed {
		t.Fatalf("TracingPolicy in M0 = %q", reason)
	}

	if reason, msg, _ := admin.Check(ctx, kinds.CiliumClusterwideNetworkPolicy, ""); reason != v1alpha1.ReasonKindNotPermitted || !strings.Contains(msg, "ciliumClusterwide") {
		t.Fatalf("disabled family = %q %q", reason, msg)
	}

	// A user without RBAC on CNPs: the access review denies.
	nobody := rest.CopyConfig(restCfg)
	nobody.Impersonate = rest.ImpersonationConfig{UserName: "nobody", Groups: []string{"system:authenticated"}}
	reason, msg, err := checkerFor(t, nobody, opconfig.Default()).Check(ctx, kinds.CiliumNetworkPolicy, "default")
	if err != nil || reason != v1alpha1.ReasonKindNotPermitted || !strings.Contains(msg, "create") {
		t.Fatalf("nobody CNP = %q %q %v", reason, msg, err)
	}
}
