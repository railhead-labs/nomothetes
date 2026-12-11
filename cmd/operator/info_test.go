package main

import (
	"context"
	"errors"
	"testing"

	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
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
