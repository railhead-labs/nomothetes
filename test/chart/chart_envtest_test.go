//go:build envtest

package chart

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

var k8s client.Client

func TestMain(m *testing.M) {
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest start:", err)
		// Start can fail after the control plane is up (for example while
		// it waits for the default namespace), and it does not stop it then.
		_ = env.Stop()
		os.Exit(1)
	}
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = env.Stop()
		os.Exit(1)
	}
	k8s, err = client.New(cfg, client.Options{Scheme: s})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = env.Stop()
		os.Exit(1)
	}
	code := m.Run()
	_ = env.Stop()
	os.Exit(code)
}

// applyRBAC creates or replaces the rendered ServiceAccount and RBAC
// objects. Tests share one API server, so an earlier render's objects must
// be overwritten, not kept. Each object it writes is deleted when the test
// ends, so an object only one render produces (the full render's opt-in
// family role) never outlives its test, whatever order the tests run in.
func applyRBAC(t *testing.T, objs []*unstructured.Unstructured) {
	t.Helper()
	ctx := context.Background()
	for _, ns := range []string{namespace, "cilium", "shop"} {
		err := k8s.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	var written []*unstructured.Unstructured
	t.Cleanup(func() {
		for _, obj := range written {
			if err := k8s.Delete(context.Background(), obj); err != nil && !apierrors.IsNotFound(err) {
				t.Errorf("delete %s %s: %v", obj.GetKind(), obj.GetName(), err)
			}
		}
	})
	for _, o := range objs {
		switch o.GetKind() {
		case "ServiceAccount", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding":
		default:
			continue
		}
		obj := o.DeepCopy()
		err := k8s.Create(ctx, obj)
		if apierrors.IsAlreadyExists(err) {
			live := &unstructured.Unstructured{}
			live.SetGroupVersionKind(obj.GroupVersionKind())
			if err = k8s.Get(ctx, client.ObjectKeyFromObject(obj), live); err == nil {
				obj.SetResourceVersion(live.GetResourceVersion())
				err = k8s.Update(ctx, obj)
			}
		}
		if err != nil {
			t.Fatalf("%s %s: %v", o.GetKind(), o.GetName(), err)
		}
		written = append(written, obj)
	}
}

type sarCase struct {
	user                                 string
	verb, group, resource, sub, ns, name string
	want                                 bool
}

// checkSAR asks the API server whether c.user may do what c describes. The
// RBAC authorizer reads roles and bindings from informer caches, so a write
// (or delete) made a moment earlier may not have reached it yet: checkSAR
// asks again, with a fresh review, until the answer is c.want or ten
// seconds pass, and reports the last answer only then.
func checkSAR(t *testing.T, c sarCase) {
	t.Helper()
	var allowed bool
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		sar := &authorizationv1.SubjectAccessReview{Spec: authorizationv1.SubjectAccessReviewSpec{
			User: c.user,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Verb: c.verb, Group: c.group, Resource: c.resource, Subresource: c.sub, Namespace: c.ns, Name: c.name,
			},
		}}
		if strings.HasPrefix(c.user, "system:serviceaccount:") {
			parts := strings.Split(c.user, ":")
			sar.Spec.Groups = []string{"system:serviceaccounts", "system:serviceaccounts:" + parts[2], "system:authenticated"}
		}
		if err := k8s.Create(context.Background(), sar); err != nil {
			t.Fatal(err)
		}
		allowed = sar.Status.Allowed
		if allowed == c.want || time.Now().After(deadline) {
			break
		}
	}
	if allowed != c.want {
		t.Errorf("%s %s %s/%s/%s ns=%q name=%q: allowed=%v, want %v", c.user, c.verb, c.group, c.resource, c.sub, c.ns, c.name, allowed, c.want)
	}
}

const operatorSA = "system:serviceaccount:nomothetes-system:nomothetes-operator"

func TestRenderedOperatorRBAC(t *testing.T) {
	applyRBAC(t, mustRender(t))
	cases := []sarCase{
		{operatorSA, "create", "cilium.io", "ciliumnetworkpolicies", "", "shop", "", true},
		{operatorSA, "update", "cilium.io", "ciliumnetworkpolicies", "", "shop", "web", true},
		{operatorSA, "patch", "cilium.io", "ciliumnetworkpolicies", "", "shop", "web", false},
		{operatorSA, "create", "cilium.io", "ciliumclusterwidenetworkpolicies", "", "", "", false}, // opt-in family
		{operatorSA, "update", "policy.nomothetes.io", "managedpolicies", "status", "shop", "web", true},
		{operatorSA, "update", "policy.nomothetes.io", "managedpolicies", "", "shop", "web", false},
		{operatorSA, "watch", "admissionregistration.k8s.io", "validatingadmissionpolicies", "", "", "", true},
		{operatorSA, "watch", "admissionregistration.k8s.io", "validatingadmissionpolicybindings", "", "", "", true},
		{operatorSA, "update", "", "configmaps", "", namespace, "nomothetes-info", true},
		{operatorSA, "update", "", "configmaps", "", namespace, "nomothetes-config", false},
		{operatorSA, "get", "", "configmaps", "", "kube-system", "cilium-config", true},
		{operatorSA, "list", "", "configmaps", "", "kube-system", "", false},
		{operatorSA, "get", "coordination.k8s.io", "leases", "", "kube-system", "cilium-operator-resource-lock", true},
		{operatorSA, "update", "coordination.k8s.io", "leases", "", namespace, "nomothetes-operator-leader", true},
		{operatorSA, "get", "", "namespaces", "", "", "kube-system", true},
		{operatorSA, "get", "", "secrets", "", namespace, "", false},
		{operatorSA, "create", "", "pods", "exec", "kube-system", "cilium-x", false},
		{operatorSA, "get", "", "pods", "proxy", "kube-system", "cilium-x", false},
		{operatorSA, "list", "", "pods", "", "", "", false},
	}
	// Allowed cases first. Between them they use each of the operator's
	// bindings in this render, so once they pass the authorizer has seen
	// all of them, and a refused case cannot pass only because a wrong
	// grant in one of them has not reached the authorizer yet.
	for _, want := range []bool{true, false} {
		for _, c := range cases {
			if c.want == want {
				checkSAR(t, c)
			}
		}
	}
}

func TestRenderedOptInFamilyRBAC(t *testing.T) {
	applyRBAC(t, mustRender(t, valuesFiles()["full"]...))
	checkSAR(t, sarCase{operatorSA, "create", "cilium.io", "ciliumclusterwidenetworkpolicies", "", "", "", true})
	checkSAR(t, sarCase{operatorSA, "get", "", "configmaps", "", "cilium", "cilium-config", true})
}

func TestRenderedUserRoles(t *testing.T) {
	objs := mustRender(t, valuesFiles()["full"]...)
	applyRBAC(t, objs)
	ctx := context.Background()
	bind := []client.Object{
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
			"metadata": map[string]any{"name": "tel", "namespace": namespace},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "nomothetes-telemetry"},
			"subjects": []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "tess"}},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "view"},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "nomothetes-view"},
			"subjects": []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "vic"}},
		}},
		&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
			"metadata": map[string]any{"name": "override"},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "nomothetes-protected-override"},
			"subjects": []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": "pam"}},
		}},
	}
	t.Cleanup(func() {
		for _, b := range bind {
			if err := k8s.Delete(context.Background(), b); err != nil && !apierrors.IsNotFound(err) {
				t.Errorf("delete %s %s: %v", b.GetObjectKind().GroupVersionKind().Kind, b.GetName(), err)
			}
		}
	})
	for _, b := range bind {
		if err := k8s.Create(ctx, b); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []sarCase{
		// ProxyGet("", "nomothetes", "http", ...) requests exactly this name.
		{"tess", "get", "", "services", "proxy", namespace, "nomothetes:http", true},
		{"tess", "get", "", "services", "proxy", namespace, "http:nomothetes:http", false},
		{"tess", "create", "", "services", "proxy", namespace, "nomothetes:http", false},
		{"vic", "list", "cilium.io", "ciliumendpoints", "", "", "", true},
		{"vic", "list", "policy.nomothetes.io", "managedpolicies", "", "", "", true},
		{"vic", "list", "", "pods", "", "", "", false},
		{"vic", "get", "", "secrets", "", namespace, "", false},
		{"pam", "use", "policy.nomothetes.io", "protectednamespaces", "", "", "kube-system", true},
		{"pam", "use", "policy.nomothetes.io", "protectednamespaces", "", "", "payments", false},
		{"pam", "use", "policy.nomothetes.io", "protectednamespaces", "", "", "", false},
	} {
		checkSAR(t, c)
	}
}

// The rendered pod passes the restricted Pod Security Standard, which
// envtest's API server enforces through the PodSecurity admission plugin.
func TestDeploymentPassesRestrictedPodSecurity(t *testing.T) {
	ctx := context.Background()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "pss-restricted", Labels: map[string]string{
		"pod-security.kubernetes.io/enforce":         "restricted",
		"pod-security.kubernetes.io/enforce-version": "latest",
	}}}
	// envtest runs no namespace controller, so a namespace is never deleted:
	// a second run in the same process reuses it.
	if err := k8s.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, name := range []string{"operator", "operator-bad"} {
			p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns.Name}}
			if err := k8s.Delete(context.Background(), p); err != nil && !apierrors.IsNotFound(err) {
				t.Errorf("delete pod %s: %v", name, err)
			}
		}
	})
	tmpl := deployment(t, mustRender(t)).Spec.Template
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "operator", Namespace: ns.Name, Labels: tmpl.Labels}, Spec: tmpl.Spec}
	if err := k8s.Create(ctx, pod.DeepCopy()); err != nil {
		t.Fatalf("the operator pod must pass restricted Pod Security: %v", err)
	}
	// Control: the same pod with privilege escalation allowed is refused,
	// which proves the plugin is enforcing.
	bad := pod.DeepCopy()
	bad.Name = "operator-bad"
	yes := true
	bad.Spec.Containers[0].SecurityContext.AllowPrivilegeEscalation = &yes
	if err := k8s.Create(ctx, bad); err == nil || !strings.Contains(err.Error(), "violates PodSecurity") {
		t.Fatalf("expected a PodSecurity violation, got %v", err)
	}
}
