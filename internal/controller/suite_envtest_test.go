//go:build envtest

package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap/zapcore"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// Shared by every envtest in this package. Tests run one at a time.
var (
	testEnv    *envtest.Environment
	restCfg    *rest.Config
	k8s        client.Client // admin client, uncached
	testCfg    *opconfig.Config
	guardState atomic.Pointer[admission.GuardResult]
	validator  *fakeValidator
	// While configFault is set, every operator read of cilium-config fails
	// with Forbidden; while configTimeout is set, with a server timeout.
	// configFailures counts those failed reads.
	configFault, configTimeout atomic.Bool
	configFailures             atomic.Int64
)

const (
	waitShort = 15 * time.Second
	ciliumNS  = "kube-system"
)

// testProtected stands in for admission.CheckProtected (M0.04) with the MP
// rule of design §3: a protected namespace needs allow-protected: "true".
func testProtected(p v1alpha1.PolicyObject, _ *render.Result, cfg *opconfig.Config) admission.ProtectedDecision {
	if p.ClusterScoped() || !cfg.IsProtected(p.GetNamespace()) {
		return admission.ProtectedDecision{Allowed: true}
	}
	if p.GetAnnotations()[v1alpha1.AnnotationAllowProtected] == "true" {
		return admission.ProtectedDecision{Protected: true, Allowed: true, Message: "override set"}
	}
	return admission.ProtectedDecision{Protected: true, Message: "namespace " + p.GetNamespace() + " is protected; set " + v1alpha1.AnnotationAllowProtected + ": \"true\""}
}

func setGuard(state nomoinfo.GuardState, mismatches ...admission.Mismatch) {
	guardState.Store(&admission.GuardResult{State: state, Mismatches: mismatches})
}

// faultyReader is the operator's uncached reader, except that reads of
// cilium-config fail while configFault or configTimeout is set.
type faultyReader struct{ client.Reader }

func (r faultyReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if key.Name == CiliumConfigName {
		configMaps := schema.GroupResource{Resource: "configmaps"}
		switch {
		case configFault.Load():
			configFailures.Add(1)
			return apierrors.NewForbidden(configMaps, key.Name, errors.New("test fault"))
		case configTimeout.Load():
			configFailures.Add(1)
			return apierrors.NewServerTimeout(configMaps, "get", 1)
		}
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

func TestMain(m *testing.M) {
	os.Exit(runSuite(m))
}

func runSuite(m *testing.M) int {
	// Operator logs: errors only, unless NOMO_ENVTEST_VERBOSE is set.
	level := zapcore.ErrorLevel
	if os.Getenv("NOMO_ENVTEST_VERBOSE") != "" {
		level = zapcore.DebugLevel
	}
	logf.SetLogger(zap.New(zap.WriteTo(os.Stderr), zap.Level(level)))
	testEnv = &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "config", "crd", "bases"),
			filepath.Join("testdata", "crds"),
		},
		ErrorIfCRDPathMissing: true,
	}
	var err error
	restCfg, err = testEnv.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "envtest start:", err)
		return 1
	}
	defer func() {
		if err := testEnv.Stop(); err != nil {
			fmt.Fprintln(os.Stderr, "envtest stop:", err)
		}
	}()
	scheme, err := Scheme()
	if err == nil {
		err = apiextensionsv1.AddToScheme(scheme) // the warning test edits a CRD
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "scheme:", err)
		return 1
	}
	k8s, err = client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		return 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := seedCilium(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "seed cilium:", err)
		return 1
	}

	testCfg = opconfig.Default()
	testCfg.Kinds.CiliumClusterwide = true
	testCfg.Reconcile.ProbeTimeout = metav1.Duration{Duration: 4 * time.Second}
	setGuard(nomoinfo.GuardGuarded)

	mgr, err := NewManager(restCfg, testCfg, ManagerOptions{MetricsAddr: "0", HealthAddr: "0"})
	if err != nil {
		fmt.Fprintln(os.Stderr, "manager:", err)
		return 1
	}
	err = Setup(mgr, Options{
		Config: testCfg,
		Guard: admission.GuardFunc(func(context.Context) (admission.GuardResult, error) {
			return *guardState.Load(), nil
		}),
		Protected:    testProtected,
		Facts:        NewCiliumFacts(faultyReader{mgr.GetAPIReader()}, ciliumNS, 0),
		PollInterval: 200 * time.Millisecond,
		KindCacheTTL: -1,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		return 1
	}
	go func() {
		if err := mgr.Start(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "manager stopped:", err)
		}
	}()
	validator = &fakeValidator{c: k8s, seen: map[types.UID]int64{}}
	go validator.run(ctx)
	return m.Run()
}

// seedCilium creates what the operator reads in the Cilium namespace:
// cilium-config with shadow-safe settings and a held cilium-operator Lease.
func seedCilium(ctx context.Context) error {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: ciliumNS},
		Data:       map[string]string{"enable-non-default-deny-policies": "true", "enable-policy": "default"},
	}
	if err := k8s.Create(ctx, cm); err != nil {
		return err
	}
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumOperatorLease, Namespace: ciliumNS},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       ptr.To("cilium-operator-test"),
			RenewTime:            &metav1.MicroTime{Time: time.Now()},
			LeaseDurationSeconds: ptr.To(int32(24 * 3600)),
		},
	}
	return k8s.Create(ctx, lease)
}

// setCiliumConfig sets one cilium-config key ("" deletes it) and returns a
// function that restores the old value.
func setCiliumConfig(t *testing.T, key, value string) func() {
	t.Helper()
	ctx := context.Background()
	cm := &corev1.ConfigMap{}
	if err := k8s.Get(ctx, types.NamespacedName{Namespace: ciliumNS, Name: CiliumConfigName}, cm); err != nil {
		t.Fatal(err)
	}
	old, had := cm.Data[key]
	if value == "" {
		delete(cm.Data, key)
	} else {
		cm.Data[key] = value
	}
	if err := k8s.Update(ctx, cm); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := k8s.Get(ctx, types.NamespacedName{Namespace: ciliumNS, Name: CiliumConfigName}, cm); err != nil {
			t.Fatal(err)
		}
		if had {
			cm.Data[key] = old
		} else {
			delete(cm.Data, key)
		}
		if err := k8s.Update(ctx, cm); err != nil {
			t.Fatal(err)
		}
	}
}

// fakeValidator stands in for the cilium-operator policy validator: for every
// CNP and CCNP whose generation it has not seen, it writes the Valid
// condition, and only when status or message change, as the real one does.
// spec.description "invalid" makes a policy invalid.
type fakeValidator struct {
	c      client.Client
	paused atomic.Bool
	mu     sync.Mutex
	seen   map[types.UID]int64
}

var ciliumKinds = []schema.GroupVersionKind{
	{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"},
	{Group: "cilium.io", Version: "v2", Kind: "CiliumClusterwideNetworkPolicy"},
}

func (v *fakeValidator) run(ctx context.Context) {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for _, gvk := range ciliumKinds {
			list := &unstructured.UnstructuredList{}
			list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
			if err := v.c.List(ctx, list); err != nil {
				continue // CCNP may not be installed yet
			}
			for i := range list.Items {
				v.validate(ctx, &list.Items[i])
			}
		}
	}
}

func (v *fakeValidator) validate(ctx context.Context, u *unstructured.Unstructured) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.paused.Load() || v.seen[u.GetUID()] == u.GetGeneration() {
		return
	}
	status, msg := "True", "Policy validation succeeded"
	if d, _, _ := unstructured.NestedString(u.Object, "spec", "description"); d == "invalid" {
		status, msg = "False", "test marker: spec.description is invalid"
	}
	if old := validCondition(u); old == nil || string(old.Status) != status || old.Message != msg {
		ltt := time.Now().UTC().Format(time.RFC3339)
		if old != nil && string(old.Status) == status {
			ltt = old.LastTransitionTime.UTC().Format(time.RFC3339)
		}
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{
			"type": "Valid", "status": status, "message": msg, "lastTransitionTime": ltt,
		}}, "status", "conditions")
		if err := v.c.Status().Update(ctx, u); err != nil {
			return // retried on the next tick
		}
	}
	v.seen[u.GetUID()] = u.GetGeneration()
}

// --- helpers ---

var nsCounter atomic.Int32

// newNamespace creates a fresh namespace for one test. envtest cannot delete
// namespaces, so they are never cleaned up.
func newNamespace(t *testing.T) string {
	t.Helper()
	name := fmt.Sprintf("t%d-%s", nsCounter.Add(1), strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name())))
	if len(name) > 63 {
		name = name[:63]
	}
	name = strings.TrimRight(name, "-")
	if err := k8s.Create(context.Background(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil {
		t.Fatal(err)
	}
	return name
}

// cnpSpec is a minimal valid CNP spec selecting app=<app>.
func cnpSpec(app string) map[string]any {
	return map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": app}},
		"ingress":          []any{map[string]any{"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"app": "web"}}}}},
	}
}

func embedded(kind, name string, spec map[string]any) map[string]any {
	return map[string]any{
		"apiVersion": "cilium.io/v2", "kind": kind,
		"metadata": map[string]any{"name": name},
		"spec":     spec,
	}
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

// createMP creates an MP whose resource and candidate are CNPs with the given
// specs (nil leaves one out).
func createMP(t *testing.T, ns, name string, resource, candidate map[string]any, mutate ...func(*v1alpha1.ManagedPolicy)) *v1alpha1.ManagedPolicy {
	t.Helper()
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}}
	if resource != nil {
		mp.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", name, resource))
	}
	if candidate != nil {
		mp.Spec.Candidate = raw(t, embedded("CiliumNetworkPolicy", name, candidate))
	}
	for _, f := range mutate {
		f(mp)
	}
	if err := k8s.Create(context.Background(), mp); err != nil {
		t.Fatalf("create MP: %v", err)
	}
	return mp
}

// updateMP re-reads the MP, applies mutate and updates it, retrying on conflict.
func updateMP(t *testing.T, ns, name string, mutate func(*v1alpha1.ManagedPolicy)) {
	t.Helper()
	eventually(t, waitShort, func() error {
		mp := getMP(t, ns, name)
		mutate(mp)
		return k8s.Update(context.Background(), mp)
	})
}

func getMP(t *testing.T, ns, name string) *v1alpha1.ManagedPolicy {
	t.Helper()
	mp := &v1alpha1.ManagedPolicy{}
	if err := k8s.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, mp); err != nil {
		t.Fatalf("get MP: %v", err)
	}
	return mp
}

// eventually polls fn every 100 ms until it returns nil or timeout passes.
func eventually(t *testing.T, timeout time.Duration, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := fn()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s: %v", timeout, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitCondition waits until the MP's condition has the status and reason at
// the current generation, and returns the MP.
func waitCondition(t *testing.T, ns, name, condType string, status metav1.ConditionStatus, reason string) *v1alpha1.ManagedPolicy {
	t.Helper()
	var mp *v1alpha1.ManagedPolicy
	eventually(t, waitShort, func() error {
		mp = getMP(t, ns, name)
		c := meta.FindStatusCondition(mp.Status.Conditions, condType)
		switch {
		case c == nil:
			return fmt.Errorf("no %s condition; conditions = %+v", condType, mp.Status.Conditions)
		case c.ObservedGeneration != mp.Generation:
			return fmt.Errorf("%s observedGeneration %d, generation %d", condType, c.ObservedGeneration, mp.Generation)
		case c.Status != status || c.Reason != reason:
			return fmt.Errorf("%s = %s %s (%s), want %s %s", condType, c.Status, c.Reason, c.Message, status, reason)
		}
		return nil
	})
	return mp
}

func condition(mp *v1alpha1.ManagedPolicy, condType string) *metav1.Condition {
	return meta.FindStatusCondition(mp.Status.Conditions, condType)
}

// getCilium reads a CNP (namespace set) or CCNP (namespace "").
func getCilium(ns, name string) (*unstructured.Unstructured, error) {
	u := &unstructured.Unstructured{}
	kind := "CiliumNetworkPolicy"
	if ns == "" {
		kind = "CiliumClusterwideNetworkPolicy"
	}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kind})
	err := k8s.Get(context.Background(), types.NamespacedName{Namespace: ns, Name: name}, u)
	return u, err
}

func mustGetCilium(t *testing.T, ns, name string) *unstructured.Unstructured {
	t.Helper()
	var u *unstructured.Unstructured
	eventually(t, waitShort, func() error {
		var err error
		u, err = getCilium(ns, name)
		return err
	})
	return u
}

// rendered renders mp the way the operator does, for expected names and hashes.
func rendered(t *testing.T, mp *v1alpha1.ManagedPolicy) *render.Result {
	t.Helper()
	res, err := render.Render(render.OwnerOf(mp), &mp.Spec, render.Options{})
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	return res
}

func isNotFound(err error) bool { return apierrors.IsNotFound(err) }

func ptrTime(t metav1.Time) *metav1.Time { return &t }

type errString string

func (e errString) Error() string { return string(e) }

// listOwned returns the names of CNPs in ns carrying the owner label value.
func listOwned(t *testing.T, ns, owner string) []string {
	t.Helper()
	list := &metav1.PartialObjectMetadataList{}
	list.SetGroupVersionKind(ciliumKinds[0].GroupVersion().WithKind("CiliumNetworkPolicyList"))
	if err := k8s.List(context.Background(), list, client.InNamespace(ns), client.MatchingLabels{v1alpha1.LabelOwner: owner}); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range list.Items {
		out = append(out, i.Name)
	}
	return out
}

func waitGone(t *testing.T, ns, name string) {
	t.Helper()
	eventually(t, waitShort, func() error {
		if _, err := getCilium(ns, name); !isNotFound(err) {
			return fmt.Errorf("%s/%s still exists (err=%v)", ns, name, err)
		}
		return nil
	})
}

// removeMP deletes an MP and then every CNP carrying its owner label (envtest
// runs no garbage collector), and waits until all are gone. Tests that use a
// fixed name in a shared namespace (kube-system) call it from t.Cleanup, so
// the suite can run again in the same process (go test -count=2). The MP goes
// first, but a pass that read it before it was deleted can still create a
// child after that. So every attempt deletes whatever is still listed, and
// the wait ends only when a listing finds nothing.
func removeMP(t *testing.T, ns, name string) {
	t.Helper()
	ctx := context.Background()
	if err := k8s.Delete(ctx, &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}); err != nil && !isNotFound(err) {
		t.Fatalf("delete MP %s/%s: %v", ns, name, err)
	}
	eventually(t, waitShort, func() error {
		if err := k8s.Get(ctx, types.NamespacedName{Namespace: ns, Name: name}, &v1alpha1.ManagedPolicy{}); !isNotFound(err) {
			return fmt.Errorf("MP %s/%s still exists (err=%v)", ns, name, err)
		}
		return nil
	})
	owner := ns + "." + name
	eventually(t, waitShort, func() error {
		left := listOwned(t, ns, owner)
		for _, child := range left {
			u := &unstructured.Unstructured{}
			u.SetGroupVersionKind(ciliumKinds[0])
			u.SetNamespace(ns)
			u.SetName(child)
			if err := k8s.Delete(ctx, u); err != nil && !isNotFound(err) && !meta.IsNoMatchError(err) {
				return fmt.Errorf("delete CNP %s/%s: %w", ns, child, err)
			}
		}
		if len(left) > 0 {
			return fmt.Errorf("children of %s/%s still exist: %v", ns, name, left)
		}
		return nil
	})
}

// touch changes an annotation so the MP reconciles without a generation change.
func touch(t *testing.T, ns, name string) {
	t.Helper()
	updateMP(t, ns, name, func(m *v1alpha1.ManagedPolicy) {
		if m.Annotations == nil {
			m.Annotations = map[string]string{}
		}
		m.Annotations["test.nomothetes.io/touch"] = time.Now().Format(time.RFC3339Nano)
	})
}
