package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestImageVersion(t *testing.T) {
	for image, want := range map[string]string{
		"quay.io/cilium/cilium:v1.20.5@sha256:0123": "1.20.5",
		"quay.io/cilium/cilium:1.18.17":             "1.18.17",
		"localhost:5000/cilium:v1.19.0-rc.1":        "1.19.0-rc.1",
		"localhost:5000/cilium":                     "unknown",
		"quay.io/cilium/cilium:latest":              "unknown",
		"quay.io/cilium/cilium@sha256:0123":         "unknown",
		"":                                          "unknown",
	} {
		if got := imageVersion(image); got != want {
			t.Errorf("imageVersion(%q) = %q, want %q", image, got, want)
		}
	}
}

func TestValidatorDisabledByArgs(t *testing.T) {
	off := []corev1.Container{{Args: []string{"--config-dir=/tmp", "--validate-network-policy=false"}}}
	offSplit := []corev1.Container{{Command: []string{"cilium-operator", "--validate-network-policy", "false"}}}
	on := []corev1.Container{{Args: []string{"--validate-network-policy=true"}}}
	if !validatorDisabledByArgs(off) || !validatorDisabledByArgs(offSplit) {
		t.Fatal("=false and a separate false must disable the validator")
	}
	if validatorDisabledByArgs(on) || validatorDisabledByArgs(nil) {
		t.Fatal("true or absent must not disable the validator")
	}
}

func TestLeaseHeld(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	lease := func(holder string, renewedAgo time.Duration, durationSec int32) *coordinationv1.Lease {
		return &coordinationv1.Lease{Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       ptr.To(holder),
			RenewTime:            &metav1.MicroTime{Time: now.Add(-renewedAgo)},
			LeaseDurationSeconds: ptr.To(durationSec),
		}}
	}
	if !leaseHeld(lease("op-1", 5*time.Second, 15), now) {
		t.Fatal("a fresh lease is held")
	}
	if leaseHeld(lease("op-1", 20*time.Second, 15), now) {
		t.Fatal("an expired lease is not held")
	}
	if leaseHeld(lease("", time.Second, 15), now) {
		t.Fatal("a lease without a holder is not held")
	}
	if leaseHeld(&coordinationv1.Lease{}, now) {
		t.Fatal("an empty lease is not held")
	}
}

func factsScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCiliumFactsReadsEverything(t *testing.T) {
	now := time.Now()
	objs := []client.Object{
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
			Data:       map[string]string{"enable-non-default-deny-policies": "true", "enable-policy": "default", "validate-network-policy": "true"},
		},
		&appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumAgentDaemonSet, Namespace: "kube-system"},
			Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
				{Name: "cilium-agent", Image: "quay.io/cilium/cilium:v1.20.5@sha256:0123"},
			}}}},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumOperatorDeployment, Namespace: "kube-system"},
			Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
				{Name: "cilium-operator", Args: []string{"--validate-network-policy=false"}},
			}}}},
		},
		&coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumOperatorLease, Namespace: "kube-system"},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To("op-1"),
				RenewTime:            &metav1.MicroTime{Time: now},
				LeaseDurationSeconds: ptr.To(int32(15)),
			},
		},
	}
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(objs...).Build()
	f, err := NewCiliumFacts(c, "kube-system", 0).Facts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !f.Cilium.Config.ShadowSafe() || f.Cilium.Config.EnablePolicy != "default" {
		t.Fatalf("config = %+v", f.Cilium.Config)
	}
	if f.Cilium.Version != "1.20.5" || f.CiliumMinor() != 20 {
		t.Fatalf("version = %q", f.Cilium.Version)
	}
	if !f.ValidatorDisabled {
		t.Fatal("the Deployment args must disable the validator")
	}
	if !f.Cilium.OperatorLeaseHeld {
		t.Fatal("the lease is held")
	}
}

func TestCiliumFactsDefaultsWhenNothingExists(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).Build()
	f, err := NewCiliumFacts(c, "kube-system", 0).Facts(context.Background())
	if err != nil {
		t.Fatalf("NotFound must not be an error: %v", err)
	}
	if f.Cilium.Config.ShadowSafe() || f.Cilium.OperatorLeaseHeld || f.ValidatorDisabled || f.Cilium.Version != "unknown" {
		t.Fatalf("facts = %+v, want conservative defaults", f)
	}
}

// Design §16.3 item 8: candidates are safe only while
// enable-non-default-deny-policies is explicitly true. False, missing or
// unreadable is unsafe.
func TestCiliumFactsShadowSafety(t *testing.T) {
	for _, tc := range []struct {
		name string
		data map[string]string // nil: no cilium-config at all
		safe bool
	}{
		{"true", map[string]string{"enable-non-default-deny-policies": "true"}, true},
		{"false", map[string]string{"enable-non-default-deny-policies": "false"}, false},
		{"key missing", map[string]string{"enable-policy": "default"}, false},
		{"no cilium-config", nil, false},
		{"not a boolean", map[string]string{"enable-non-default-deny-policies": "maybe"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(factsScheme(t))
			if tc.data != nil {
				b = b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
					Data:       tc.data,
				})
			}
			f, err := NewCiliumFacts(b.Build(), "kube-system", 0).Facts(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got := f.Cilium.Config.ShadowSafe(); got != tc.safe {
				t.Fatalf("ShadowSafe() = %v, want %v", got, tc.safe)
			}
		})
	}
}

// A read that fails with anything but NotFound is returned. Only a failed
// read of cilium-config can carry errCiliumConfigUnreadable, the one failure
// the reconciler acts on before it retries (design §16.3 item 8); Forbidden
// carries it at once.
func TestCiliumFactsMarksAnUnreadableConfig(t *testing.T) {
	failing := func(name string) client.Client {
		return fake.NewClientBuilder().WithScheme(factsScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if key.Name == name {
					return apierrors.NewForbidden(schema.GroupResource{}, key.Name, errors.New("test fault"))
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).Build()
	}
	f, err := NewCiliumFacts(failing(CiliumConfigName), "kube-system", 0).Facts(context.Background())
	if !errors.Is(err, errCiliumConfigUnreadable) || !apierrors.IsForbidden(err) || f.Cilium.Config.ShadowSafe() {
		t.Fatalf("cilium-config unreadable: err = %v, ShadowSafe = %v", err, f.Cilium.Config.ShadowSafe())
	}
	_, err = NewCiliumFacts(failing(CiliumOperatorLease), "kube-system", 0).Facts(context.Background())
	if err == nil || errors.Is(err, errCiliumConfigUnreadable) {
		t.Fatalf("Lease unreadable: err = %v, want an error without errCiliumConfigUnreadable", err)
	}
}

// Failed reads of cilium-config (design §16.3 item 8): Forbidden is
// unreadable at once. Any other failure (a timeout, a 5xx) keeps the last
// value read, so the reconciler keeps the candidates, until reads have failed
// without a break for more than ciliumConfigGrace (2 minutes); then the
// setting is unreadable and the candidates go. A successful read restarts
// that clock. The ttl is the reconciler's 15 seconds, and every step comes
// after it expires, so the clock is shown to outlive the cache.
func TestCiliumFactsConfigReadFailures(t *testing.T) {
	var fault error
	cl := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
		Data:       map[string]string{"enable-non-default-deny-policies": "true"},
	}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Name == CiliumConfigName && fault != nil {
				return fault
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	configMaps := schema.GroupResource{Resource: "configmaps"}
	timeout := apierrors.NewServerTimeout(configMaps, "get", 1)
	forbidden := apierrors.NewForbidden(configMaps, CiliumConfigName, errors.New("test fault"))
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	type step struct {
		at         time.Duration // after start
		fault      error         // nil: the read succeeds
		unreadable bool          // errCiliumConfigUnreadable: the reconciler deletes the candidates
		safe       bool          // ShadowSafe in the facts returned
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"a timeout for up to the grace keeps the last value", []step{
			{0, nil, false, true},
			{20 * time.Second, timeout, false, true},
			{80 * time.Second, timeout, false, true},
			{20*time.Second + ciliumConfigGrace, timeout, false, true},
		}},
		{"failing for more than the grace is unreadable", []step{
			{0, nil, false, true},
			{20 * time.Second, timeout, false, true},
			{20*time.Second + ciliumConfigGrace + time.Second, timeout, true, false},
		}},
		{"Forbidden is unreadable at once", []step{
			{0, nil, false, true},
			{20 * time.Second, forbidden, true, false},
		}},
		{"a successful read restarts the clock", []step{
			{0, timeout, false, false}, // nothing read yet: no last value, and nothing deleted
			{90 * time.Second, nil, false, true},
			{110 * time.Second, timeout, false, true},
			{110*time.Second + ciliumConfigGrace, timeout, false, true}, // 230s after the first failure
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := NewCiliumFacts(cl, "kube-system", 15*time.Second)
			for i, s := range tc.steps {
				fault = s.fault
				src.now = func() time.Time { return start.Add(s.at) }
				f, err := src.Facts(context.Background())
				if (err != nil) != (s.fault != nil) {
					t.Fatalf("step %d (%s): err = %v, want an error only while the read fails", i, s.at, err)
				}
				if got := errors.Is(err, errCiliumConfigUnreadable); got != s.unreadable {
					t.Fatalf("step %d (%s): unreadable = %v, want %v (err = %v)", i, s.at, got, s.unreadable, err)
				}
				if got := f.Cilium.Config.ShadowSafe(); got != s.safe {
					t.Fatalf("step %d (%s): ShadowSafe = %v, want %v", i, s.at, got, s.safe)
				}
			}
		})
	}
}

func TestCiliumFactsConfigDisablesValidator(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "cilium"},
		Data:       map[string]string{"validate-network-policy": "false"},
	}
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(cm).Build()
	f, _ := NewCiliumFacts(c, "cilium", 0).Facts(context.Background())
	if !f.ValidatorDisabled || f.Cilium.Namespace != "cilium" {
		t.Fatalf("facts = %+v", f)
	}
}

func TestCiliumFactsCachesForTTL(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
		Data:       map[string]string{"enable-non-default-deny-policies": "true"},
	}
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(cm).Build()
	src := NewCiliumFacts(c, "kube-system", time.Minute)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	src.now = func() time.Time { return now }
	if f, _ := src.Facts(context.Background()); !f.Cilium.Config.ShadowSafe() {
		t.Fatal("first read")
	}
	cm.Data["enable-non-default-deny-policies"] = "false"
	if err := c.Update(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	if f, _ := src.Facts(context.Background()); !f.Cilium.Config.ShadowSafe() {
		t.Fatal("within the ttl the cached value is returned")
	}
	now = now.Add(2 * time.Minute)
	if f, _ := src.Facts(context.Background()); f.Cilium.Config.ShadowSafe() {
		t.Fatal("after the ttl the facts are read again")
	}
}
