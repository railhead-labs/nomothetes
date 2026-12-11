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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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

// removeClusterPolicy deletes the CMP (envtest runs no garbage collector) and
// then the CCNP CRD, and waits until both are gone and the kind is no longer
// served: the state the suite starts in. The CRD takes its CCNPs with it: the
// API server's CRD finalizer deletes every instance before the CRD goes, and
// the API server refuses to create one while the CRD is terminating. So no
// CCNP outlives the uninstall, not even one created by a pass that read the
// CMP before it was deleted, and the children need no delete of their own.
func removeClusterPolicy(t *testing.T, name string, crds envtest.CRDInstallOptions) {
	t.Helper()
	ctx := context.Background()
	if err := k8s.Delete(ctx, &v1alpha1.ClusterManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil && !isNotFound(err) {
		t.Fatalf("delete CMP: %v", err)
	}
	if err := envtest.UninstallCRDs(restCfg, crds); err != nil {
		t.Fatalf("uninstall the CCNP CRD: %v", err)
	}
	checker := checkerFor(t, restCfg, testCfg)
	eventually(t, waitShort, func() error {
		if err := k8s.Get(ctx, types.NamespacedName{Name: name}, &v1alpha1.ClusterManagedPolicy{}); !isNotFound(err) {
			return fmt.Errorf("CMP %s still exists (err=%v)", name, err)
		}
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

// ccnpSpec is cnpSpec("api") restricted to pods in namespace shop, so
// admission.CheckProtected can prove that the CCNP selects no protected
// namespace.
func ccnpSpec() map[string]any {
	s := cnpSpec("api")
	s["endpointSelector"].(map[string]any)["matchLabels"].(map[string]any)["k8s:io.kubernetes.pod.namespace"] = "shop"
	return s
}

// The CCNP CRD is not installed when the suite starts. This test runs before
// any other CMP test and installs it. Its cleanup removes the CMP, its child
// and the CRD again, so the test can run again in the same process.
func TestClusterPolicyKindNotServedThenServed(t *testing.T) {
	crds := envtest.CRDInstallOptions{Paths: []string{filepath.Join("testdata", "crds-later")}, ErrorIfPathMissing: true}
	t.Cleanup(func() { removeClusterPolicy(t, "deny-world", crds) })
	cmp := &v1alpha1.ClusterManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-world"},
		Spec:       v1alpha1.ManagedPolicySpec{Resource: raw(t, embedded("CiliumClusterwideNetworkPolicy", "deny-world", ccnpSpec()))},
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

// touchCMP changes an annotation so the CMP reconciles without a generation change.
func touchCMP(t *testing.T, name string) {
	t.Helper()
	eventually(t, waitShort, func() error {
		c := getCMP(t, name)
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		c.Annotations["test.nomothetes.io/touch"] = time.Now().Format(time.RFC3339Nano)
		return k8s.Update(context.Background(), c)
	})
}

// ShadowUnsafe for a CMP with only spec.candidate (design §16.3 item 8).
// Dropping the unsafe candidate leaves nothing to write, and the CMP reports
// ShadowUnsafe, not ProtectedNamespace: admission.CheckProtected counts a CMP
// without children as protected, so it must judge the rendered candidate,
// whose selector stays out of every protected namespace. The candidate
// written while it was safe is deleted.
func TestShadowUnsafeClusterPolicyWithOnlyACandidate(t *testing.T) {
	crds := envtest.CRDInstallOptions{Paths: []string{filepath.Join("testdata", "crds-later")}, ErrorIfPathMissing: true}
	if _, err := envtest.InstallCRDs(restCfg, crds); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeClusterPolicy(t, "shadow-only", crds) })
	cmp := &v1alpha1.ClusterManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "shadow-only"},
		Spec:       v1alpha1.ManagedPolicySpec{Candidate: raw(t, embedded("CiliumClusterwideNetworkPolicy", "shadow-only", ccnpSpec()))},
	}
	if err := k8s.Create(context.Background(), cmp); err != nil {
		t.Fatal(err)
	}
	cmp = waitCMPCondition(t, "shadow-only", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	candName := ""
	for _, c := range cmp.Status.Children {
		if c.Role == v1alpha1.RoleCandidate {
			candName = c.Name
		}
	}
	if candName == "" {
		t.Fatalf("no candidate recorded: %+v", cmp.Status.Children)
	}
	mustGetCilium(t, "", candName)

	restore := setCiliumConfig(t, "enable-non-default-deny-policies", "false")
	defer restore()
	touchCMP(t, "shadow-only")
	cmp = waitCMPCondition(t, "shadow-only", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonShadowUnsafe)
	waitGone(t, "", candName)
	if len(cmp.Status.Children) != 0 || cmp.Status.CandidateSince != nil {
		t.Fatalf("children = %+v, candidateSince = %v; want neither", cmp.Status.Children, cmp.Status.CandidateSince)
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
