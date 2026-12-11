//go:build envtest

package admission

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// Identities used by the suites. Usernames of ServiceAccounts follow
// system:serviceaccount:<namespace>:<name>.
const (
	userAlice     = "alice" // tenant in shop: MP writes and every CNP verb
	userBob       = "bob"   // MP writes in shop, no CNP rights
	userCarol     = "carol" // MP writes in shop, CNP create only
	userPam       = "pam"   // MP and CNP everywhere, override for kube-system only
	userBree      = "bree"  // break-glass group member with CNP rights
	groupBreak    = "nomo-breakglass"
	saTenant      = "system:serviceaccount:shop:flux-applier"
	saAdmin       = "system:serviceaccount:flux-system:kustomize-controller"
	saGC          = "system:serviceaccount:kube-system:generic-garbage-collector"
	saNSCtl       = "system:serviceaccount:kube-system:namespace-controller"
	saCiliumOp    = "system:serviceaccount:kube-system:cilium-operator"
	nsShop        = "shop"
	nsPayments    = "payments"
	nsTeardown    = "teardown"
	readyDeadline = 60 * time.Second
)

var (
	testEnv  *envtest.Environment
	adminCfg *rest.Config
	admin    client.Client
	scheme   = runtime.NewScheme()
	testCfg  *opconfig.Config
)

func TestMain(m *testing.M) {
	os.Exit(runMain(m))
}

func runMain(m *testing.M) int {
	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join("..", "..", "test", "crds"),
		},
		ErrorIfCRDPathMissing: true,
	}
	var err error
	adminCfg, err = testEnv.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest start:", err)
		// Start can fail after the control plane is up (for example when it
		// installs the CRDs), and it does not stop it then.
		if err := testEnv.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "envtest stop:", err)
		}
		return 1
	}
	defer func() {
		if err := testEnv.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "envtest stop:", err)
		}
	}()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	admin, err = client.New(adminCfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		return 1
	}
	testCfg = opconfig.Default()
	testCfg.AdmissionPolicy.BreakGlassGroups = []string{groupBreak}
	testCfg.AdmissionPolicy.GitOpsAppliers = []string{saTenant, saAdmin}
	ctx := context.Background()
	if err := setup(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		return 1
	}
	return m.Run()
}

func setup(ctx context.Context) error {
	for _, ns := range []string{nsShop, nsPayments, nsTeardown, v1alpha1.DefaultNamespace, "flux-system"} {
		if err := admin.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			return err
		}
	}
	all := []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection"}
	roles := []*rbacv1.ClusterRole{
		clusterRole("test-mp-edit", rbacv1.PolicyRule{APIGroups: []string{"policy.nomothetes.io"}, Resources: []string{"managedpolicies", "clustermanagedpolicies"}, Verbs: all}),
		clusterRole("test-mp-status", rbacv1.PolicyRule{APIGroups: []string{"policy.nomothetes.io"}, Resources: []string{"managedpolicies/status", "clustermanagedpolicies/status"}, Verbs: []string{"get", "update", "patch"}}),
		clusterRole("test-cnp-all", rbacv1.PolicyRule{APIGroups: []string{"cilium.io"}, Resources: []string{"ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies", "tracingpolicies"}, Verbs: all}),
		clusterRole("test-cnp-create", rbacv1.PolicyRule{APIGroups: []string{"cilium.io"}, Resources: []string{"ciliumnetworkpolicies"}, Verbs: []string{"get", "list", "watch", "create"}}),
		clusterRole("test-cnp-status", rbacv1.PolicyRule{APIGroups: []string{"cilium.io"}, Resources: []string{"ciliumnetworkpolicies/status"}, Verbs: []string{"get", "update", "patch"}}),
		clusterRole("test-protected-kube-system", rbacv1.PolicyRule{APIGroups: []string{"policy.nomothetes.io"}, Resources: []string{"protectednamespaces"}, ResourceNames: []string{"kube-system"}, Verbs: []string{"use"}}),
	}
	for _, r := range roles {
		if err := admin.Create(ctx, r); err != nil {
			return err
		}
	}
	bindings := []client.Object{
		roleBinding(nsShop, "alice-mp", "test-mp-edit", user(userAlice)),
		roleBinding(nsShop, "alice-cnp", "test-cnp-all", user(userAlice)),
		roleBinding(nsShop, "bob-mp", "test-mp-edit", user(userBob)),
		roleBinding(nsShop, "carol-mp", "test-mp-edit", user(userCarol)),
		roleBinding(nsShop, "carol-cnp", "test-cnp-create", user(userCarol)),
		roleBinding(nsShop, "tenant-mp", "test-mp-edit", sa("shop", "flux-applier")),
		roleBinding(nsShop, "tenant-cnp", "test-cnp-all", sa("shop", "flux-applier")),
		roleBinding(nsPayments, "tenant-mp", "test-mp-edit", sa("shop", "flux-applier")),
		clusterRoleBinding("pam-mp", "test-mp-edit", user(userPam)),
		clusterRoleBinding("pam-cnp", "test-cnp-all", user(userPam)),
		clusterRoleBinding("pam-protected", "test-protected-kube-system", user(userPam)),
		clusterRoleBinding("bree-cnp", "test-cnp-all", user(userBree)),
		clusterRoleBinding("operator-cnp", "test-cnp-all", sa(v1alpha1.DefaultNamespace, v1alpha1.OperatorServiceAccount)),
		clusterRoleBinding("operator-mp", "test-mp-status", sa(v1alpha1.DefaultNamespace, v1alpha1.OperatorServiceAccount)),
		clusterRoleBinding("gc-cnp", "test-cnp-all", sa("kube-system", "generic-garbage-collector"), sa("kube-system", "namespace-controller")),
		clusterRoleBinding("gc-mp", "test-mp-edit", sa("kube-system", "generic-garbage-collector"), sa("kube-system", "namespace-controller")),
		clusterRoleBinding("cilium-operator-status", "test-cnp-status", sa("kube-system", "cilium-operator")),
		clusterRoleBinding("admin-sa", "cluster-admin", sa("flux-system", "kustomize-controller")),
	}
	for _, b := range bindings {
		if err := admin.Create(ctx, b); err != nil {
			return err
		}
	}
	want, err := ExpectedObjects(testCfg)
	if err != nil {
		return err
	}
	for _, e := range want {
		if err := admin.Create(ctx, e.Policy.DeepCopy()); err != nil {
			return fmt.Errorf("create %s: %w", e.Policy.Name, err)
		}
		if err := admin.Create(ctx, e.Binding.DeepCopy()); err != nil {
			return fmt.Errorf("create binding %s: %w", e.Binding.Name, err)
		}
	}
	return waitForPolicies(ctx)
}

// waitForPolicies waits until each VAP denies a dry-run request it must deny.
// Policies take effect asynchronously after their informers sync.
func waitForPolicies(ctx context.Context) error {
	deadline := time.Now().Add(readyDeadline)
	probes := map[string]func() error{
		PolicyAuthorizer: func() error {
			mp := newMP(nsShop, "ready-probe", cnp("ready-probe"), nil, nil) // no applied-by
			return admin.Create(ctx, mp, client.DryRunAll)
		},
		PolicyChildrenGuard: func() error {
			u := cnpObject(nsShop, "nmt-ready-probe", nil)
			return admin.Create(ctx, u) // the guard skips dry runs, so this one is real
		},
		PolicyCRDGuard: func() error {
			crd := &unstructured.Unstructured{}
			crd.SetAPIVersion("apiextensions.k8s.io/v1")
			crd.SetKind("CustomResourceDefinition")
			crd.SetName("managedpolicies.policy.nomothetes.io")
			return admin.Delete(ctx, crd, client.DryRunAll)
		},
	}
	for name, probe := range probes {
		for {
			err := probe()
			if err != nil && strings.Contains(err.Error(), "ValidatingAdmissionPolicy '"+name+"'") {
				break
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("policy %s not enforced after %s (last result: %v)", name, readyDeadline, err)
			}
			if err == nil && name == PolicyChildrenGuard {
				_ = admin.Delete(ctx, cnpObject(nsShop, "nmt-ready-probe", nil))
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	return nil
}

func clusterRole(name string, rules ...rbacv1.PolicyRule) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}, Rules: rules}
}

func user(name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: name}
}

func sa(ns, name string) rbacv1.Subject {
	return rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Namespace: ns, Name: name}
}

func roleBinding(ns, name, clusterRole string, subjects ...rbacv1.Subject) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
		Subjects:   subjects,
	}
}

func clusterRoleBinding(name, clusterRole string, subjects ...rbacv1.Subject) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
		Subjects:   subjects,
	}
}

// as returns a client that impersonates username with groups. A
// ServiceAccount username gets its ServiceAccount groups automatically.
func as(t *testing.T, username string, groups ...string) client.Client {
	t.Helper()
	cfg := rest.CopyConfig(adminCfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: username, Groups: groups}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// policyMap is an embedded spec.resource or spec.candidate object.
func policyMap(apiVersion, kind, name string, port string) map[string]any {
	return map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"ingress":          []any{map[string]any{"toPorts": []any{map[string]any{"ports": []any{map[string]any{"port": port, "protocol": "TCP"}}}}}},
		},
	}
}

func cnp(name string) map[string]any {
	return policyMap("cilium.io/v2", "CiliumNetworkPolicy", name, "80")
}
func ccnp(name string) map[string]any {
	return policyMap("cilium.io/v2", "CiliumClusterwideNetworkPolicy", name, "80")
}

func raw(obj map[string]any) *runtime.RawExtension {
	if obj == nil {
		return nil
	}
	b, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	return &runtime.RawExtension{Raw: b}
}

func newMP(ns, name string, resource, candidate map[string]any, ann map[string]string) *v1alpha1.ManagedPolicy {
	return &v1alpha1.ManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Annotations: ann},
		Spec:       v1alpha1.ManagedPolicySpec{Resource: raw(resource), Candidate: raw(candidate)},
	}
}

func newCMP(name string, resource, candidate map[string]any, ann map[string]string) *v1alpha1.ClusterManagedPolicy {
	return &v1alpha1.ClusterManagedPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: ann},
		Spec:       v1alpha1.ManagedPolicySpec{Resource: raw(resource), Candidate: raw(candidate)},
	}
}

func appliedBy(username string, more ...string) map[string]string {
	m := map[string]string{v1alpha1.AnnotationAppliedBy: username}
	for i := 0; i+1 < len(more); i += 2 {
		m[more[i]] = more[i+1]
	}
	return m
}

// cnpObject is a CiliumNetworkPolicy object as a child or a hand-made object.
func cnpObject(ns, name string, labels map[string]string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2",
		"kind":       "CiliumNetworkPolicy",
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"spec":       map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}},
	}}
	if labels != nil {
		u.SetLabels(labels)
	}
	return u
}

// childOf is the object the operator renders for owner: managed-by, the owner
// label and a controller ownerReference.
func childOf(owner v1alpha1.PolicyObject, name string) *unstructured.Unstructured {
	u := cnpObject(owner.GetNamespace(), name, map[string]string{
		v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue,
		v1alpha1.LabelOwner:     v1alpha1.OwnerValueOf(owner),
	})
	if owner.ClusterScoped() {
		u.SetKind("CiliumClusterwideNetworkPolicy")
		u.SetNamespace("")
	}
	yes := true
	u.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: v1alpha1.GroupVersion.String(), Kind: owner.PolicyKind(), Name: owner.GetName(),
		UID: owner.GetUID(), Controller: &yes, BlockOwnerDeletion: &yes,
	}})
	return u
}

func mustAllow(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("expected the request to be admitted, got: %v", err)
	}
}

// mustDeny checks that err is a denial by policy whose message contains want.
func mustDeny(t *testing.T, err error, policy, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s to deny with %q, got nil", policy, want)
	}
	msg := err.Error()
	if !strings.Contains(msg, "ValidatingAdmissionPolicy '"+policy+"' with binding '"+policy+"' denied request") {
		t.Fatalf("expected a denial by %s, got: %v", policy, err)
	}
	if !strings.Contains(msg, want) {
		t.Fatalf("denial %q does not contain %q", msg, want)
	}
}

// mustForbidRBAC checks that RBAC, not a VAP, refused the request.
func mustForbidRBAC(t *testing.T, err error) {
	t.Helper()
	if !apierrors.IsForbidden(err) || strings.Contains(err.Error(), "ValidatingAdmissionPolicy") {
		t.Fatalf("expected an RBAC Forbidden error, got: %v", err)
	}
}

func get(t *testing.T, obj client.Object) {
	t.Helper()
	if err := admin.Get(context.Background(), client.ObjectKeyFromObject(obj), obj); err != nil {
		t.Fatal(err)
	}
}

// cleanSlate deletes every policy and child object earlier tests left, so
// each test starts from what setup made and the suite passes with -count=2.
// envtest runs no garbage collector, so an orphan-deleted policy keeps its
// orphan finalizer until it is removed here. A break-glass user, whom the
// children-guard exempts, deletes the children.
func cleanSlate(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	var policies []client.Object
	mps, cmps := &v1alpha1.ManagedPolicyList{}, &v1alpha1.ClusterManagedPolicyList{}
	if err := admin.List(ctx, mps); err != nil {
		t.Fatal(err)
	}
	if err := admin.List(ctx, cmps); err != nil {
		t.Fatal(err)
	}
	for i := range mps.Items {
		policies = append(policies, &mps.Items[i])
	}
	for i := range cmps.Items {
		policies = append(policies, &cmps.Items[i])
	}
	noFinalizers := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))
	for _, p := range policies {
		if len(p.GetFinalizers()) > 0 {
			if err := admin.Patch(ctx, p, noFinalizers); client.IgnoreNotFound(err) != nil {
				t.Fatal(err)
			}
		}
		if err := admin.Delete(ctx, p); client.IgnoreNotFound(err) != nil {
			t.Fatal(err)
		}
	}
	breakGlass := as(t, userBree, groupBreak)
	for _, gvk := range []string{"cilium.io/v2/CiliumNetworkPolicyList", "cilium.io/v2/CiliumClusterwideNetworkPolicyList", "cilium.io/v1alpha1/TracingPolicyList"} {
		i := strings.LastIndex(gvk, "/")
		list := &unstructured.UnstructuredList{}
		list.SetAPIVersion(gvk[:i])
		list.SetKind(gvk[i+1:])
		if err := admin.List(ctx, list); err != nil {
			t.Fatal(err)
		}
		for j := range list.Items {
			if err := breakGlass.Delete(ctx, &list.Items[j]); client.IgnoreNotFound(err) != nil {
				t.Fatal(err)
			}
		}
	}
}
