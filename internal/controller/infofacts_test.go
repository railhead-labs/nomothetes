package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// InfoFacts marks nomoinfo.ErrCiliumConfigNotRead (queryApiExposure Unknown)
// exactly when the config it returns holds no value read from a cilium-config
// that exists. Facts, which the reconciler uses, returns the same facts with
// the same error as before: none for a cilium-config that is NotFound. The
// ttl is the reconciler's 15 seconds, and every step comes after it expires.
func TestInfoFactsMarksAConfigNotRead(t *testing.T) {
	configMaps := schema.GroupResource{Resource: "configmaps"}
	timeout := apierrors.NewServerTimeout(configMaps, "get", 1)
	forbidden := apierrors.NewForbidden(configMaps, CiliumConfigName, errors.New("test fault"))
	notFound := apierrors.NewNotFound(configMaps, CiliumConfigName)
	dsForbidden := apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "daemonsets"}, CiliumAgentDaemonSet, errors.New("test fault"))
	config := func(err error) map[string]error { return map[string]error{CiliumConfigName: err} }
	always := map[string]string{"enable-policy": "always"}
	start := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

	type step struct {
		at     time.Duration    // after start
		faults map[string]error // failed reads, by object name
	}
	for _, tc := range []struct {
		name       string
		data       map[string]string // cilium-config data; nil: no cilium-config
		steps      []step            // checked after the last one
		notRead    bool              // nomoinfo.ErrCiliumConfigNotRead
		unreadable bool              // errCiliumConfigUnreadable
		policy     string            // Config.EnablePolicy returned
	}{
		// Unknown: no enable-policy read from a cilium-config that exists.
		{"no cilium-config", nil, []step{{0, nil}}, true, false, ""},
		{"Forbidden", always, []step{{0, nil}, {20 * time.Second, config(forbidden)}}, true, true, ""},
		{"failing for more than the grace", always, []step{
			{0, nil},
			{20 * time.Second, config(timeout)},
			{20*time.Second + ciliumConfigGrace + time.Second, config(timeout)},
		}, true, true, ""},
		{"failing before any read", always, []step{{0, config(timeout)}}, true, false, ""},
		{"failing after no cilium-config", always, []step{{0, config(notFound)}, {20 * time.Second, config(timeout)}}, true, false, ""},
		// Kept: the config returned was read.
		{"last value within the grace", always, []step{{0, nil}, {20 * time.Second, config(timeout)}}, false, false, "always"},
		{"DaemonSet unreadable", always, []step{{0, map[string]error{CiliumAgentDaemonSet: dsForbidden}}}, false, false, "always"},
		{"no enable-policy key", map[string]string{"enable-non-default-deny-policies": "true"}, []step{{0, nil}}, false, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var faults map[string]error
			b := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if err := faults[key.Name]; err != nil {
						return err
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			if tc.data != nil {
				b = b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
					Data:       tc.data,
				})
			}
			src := NewCiliumFacts(b.Build(), "kube-system", 15*time.Second)
			var (
				f   Facts
				err error
			)
			for _, s := range tc.steps {
				faults = s.faults
				src.now = func() time.Time { return start.Add(s.at) }
				f, err = src.InfoFacts(context.Background())
			}
			if got := errors.Is(err, nomoinfo.ErrCiliumConfigNotRead); got != tc.notRead {
				t.Fatalf("not read = %v, want %v (err = %v)", got, tc.notRead, err)
			}
			if got := errors.Is(err, errCiliumConfigUnreadable); got != tc.unreadable {
				t.Fatalf("unreadable = %v, want %v (err = %v)", got, tc.unreadable, err)
			}
			if f.Cilium.Config.EnablePolicy != tc.policy {
				t.Fatalf("enable-policy = %q, want %q", f.Cilium.Config.EnablePolicy, tc.policy)
			}
			// The reconciler's view, from the cache within the ttl.
			rf, rerr := src.Facts(context.Background())
			last := tc.steps[len(tc.steps)-1]
			if rf != f || errors.Is(rerr, nomoinfo.ErrCiliumConfigNotRead) || (rerr != nil) != (len(last.faults) > 0) {
				t.Fatalf("Facts = %+v, %v; want %+v and an error only while a read fails", rf, rerr, f)
			}
		})
	}
}
