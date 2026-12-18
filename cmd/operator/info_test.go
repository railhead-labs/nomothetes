package main

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/controller"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// Building a manager with ctrl.NewManager does not contact the API server,
// so this runs offline. (controller.NewManager runs discovery, so it is not
// used here.)
func TestAddInfoPublisher(t *testing.T) {
	mgr, err := ctrl.NewManager(&rest.Config{Host: "https://127.0.0.1:1"}, ctrl.Options{
		Metrics:                metricsserver.Options{BindAddress: "0"},
		HealthProbeBindAddress: "0",
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := opconfig.Default()
	if err := addInfoPublisher(mgr, cfg, opconfig.DefaultPath, admission.NewGuard(mgr.GetClient(), cfg)); err != nil {
		t.Fatal(err)
	}
}

func TestCiliumInfo(t *testing.T) {
	ctx := context.Background()
	facts := controller.Facts{
		Cilium:            nomoinfo.Cilium{Version: "1.20.5", Namespace: "kube-system", OperatorLeaseHeld: true},
		ValidatorDisabled: true, // from the cilium-operator args; cilium-config has no key
	}
	got, err := ciliumInfo(controller.FactsFunc(func(context.Context) (controller.Facts, error) { return facts, nil }))(ctx)
	if err != nil || got.Version != "1.20.5" || !got.OperatorLeaseHeld || got.Config.ValidateNetworkPolicy != "false" {
		t.Fatalf("ciliumInfo = %+v, %v", got, err)
	}

	// A read error is passed on together with the conservative facts.
	boom := errors.New("boom")
	conservative := controller.Facts{Cilium: nomoinfo.Cilium{Version: "unknown", Namespace: "kube-system"}}
	got, err = ciliumInfo(controller.FactsFunc(func(context.Context) (controller.Facts, error) { return conservative, boom }))(ctx)
	if !errors.Is(err, boom) || got.Version != "unknown" || got.Config.ValidateNetworkPolicy != "" {
		t.Fatalf("ciliumInfo on error = %+v, %v", got, err)
	}

	// cilium-config says false, but a cilium-operator flag or environment
	// variable turned the validator on: the setting it runs with is published.
	overridden := controller.Facts{Cilium: nomoinfo.Cilium{Version: "1.20.5", Namespace: "kube-system",
		Config: nomoinfo.CiliumConfig{ValidateNetworkPolicy: "false"}}}
	got, err = ciliumInfo(controller.FactsFunc(func(context.Context) (controller.Facts, error) { return overridden, nil }))(ctx)
	if err != nil || got.Config.ValidateNetworkPolicy != "true" {
		t.Fatalf("ciliumInfo with the validator turned back on = %+v, %v", got, err)
	}
}

// How each outcome of the controller's Cilium facts reaches the publisher:
// the error wraps nomoinfo.ErrCiliumConfigNotRead, and queryApiExposure is
// Unknown, whenever no enable-policy was read from a cilium-config that
// exists; otherwise the enable-policy read goes on to the CNP rules, also
// when another read failed. Reads failing for more than the grace carry the
// same errCiliumConfigUnreadable as Forbidden; the controller's tests drive
// that clock. The ttl is 0, so every call reads.
func TestPublisherCiliumMarksAConfigNotRead(t *testing.T) {
	configMaps := schema.GroupResource{Resource: "configmaps"}
	forbidden := apierrors.NewForbidden(configMaps, controller.CiliumConfigName, errors.New("test fault"))
	timeout := apierrors.NewServerTimeout(configMaps, "get", 1)
	leaseForbidden := apierrors.NewForbidden(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"},
		controller.CiliumOperatorLease, errors.New("test fault"))
	config := func(err error) map[string]error { return map[string]error{controller.CiliumConfigName: err} }
	always := map[string]string{"enable-policy": "always"}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		data    map[string]string  // cilium-config data; nil: no cilium-config
		calls   []map[string]error // one call per entry: failed reads, by object name
		notRead bool               // nomoinfo.ErrCiliumConfigNotRead: queryApiExposure Unknown
		policy  string             // enable-policy passed on
	}{
		{"read", map[string]string{"enable-policy": "never"}, []map[string]error{nil}, false, "never"},
		{"no enable-policy key", map[string]string{"cluster-name": "kind"}, []map[string]error{nil}, false, ""},
		{"no cilium-config", nil, []map[string]error{nil}, true, ""},
		{"Forbidden", always, []map[string]error{config(forbidden)}, true, ""},
		{"failing before any read", always, []map[string]error{config(timeout)}, true, ""},
		{"last value within the grace", always, []map[string]error{nil, config(timeout)}, false, "always"},
		{"Lease unreadable", always, []map[string]error{{controller.CiliumOperatorLease: leaseForbidden}}, false, "always"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var faults map[string]error
			b := fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
				Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
					if err := faults[key.Name]; err != nil {
						return err
					}
					return c.Get(ctx, key, obj, opts...)
				},
			})
			if tc.data != nil {
				b = b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: controller.CiliumConfigName, Namespace: "kube-system"},
					Data:       tc.data,
				})
			}
			info := publisherCilium(b.Build(), "kube-system", 0)
			var (
				got nomoinfo.Cilium
				err error
			)
			for _, f := range tc.calls {
				faults = f
				got, err = info(context.Background())
			}
			if errors.Is(err, nomoinfo.ErrCiliumConfigNotRead) != tc.notRead || got.Config.EnablePolicy != tc.policy {
				t.Fatalf("publisherCilium = %+v, %v; want not read %v, enable-policy %q", got, err, tc.notRead, tc.policy)
			}
		})
	}
}
