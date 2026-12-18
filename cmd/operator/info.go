package main

import (
	"context"
	"path/filepath"
	"time"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/controller"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/version"
)

// ciliumFactsTTL matches the reconciler's own cache of the same facts
// (controller.Setup), so both see the cluster the same way.
const ciliumFactsTTL = 15 * time.Second

// addInfoPublisher registers the nomothetes-info publisher (M0.04) with mgr.
// It runs on the leader only and writes at most once a minute. configPath is
// the --config value; the chart mounts the whole nomothetes-config ConfigMap
// in that directory, including nomoinfo.OperatorNetworkPolicyKey.
func addInfoPublisher(mgr manager.Manager, cfg *opconfig.Config, configPath string, guard admission.Guard) error {
	return mgr.Add(nomoinfo.NewPublisher(nomoinfo.PublisherOptions{
		Client:                    mgr.GetClient(),
		Reader:                    mgr.GetAPIReader(),
		Mapper:                    mgr.GetRESTMapper(),
		Config:                    cfg,
		Guard:                     guardInfo(guard),
		Cilium:                    publisherCilium(mgr.GetAPIReader(), cfg.Cilium.Namespace, ciliumFactsTTL),
		OperatorVersion:           version.Get().Version,
		ExpectedNetworkPolicyPath: filepath.Join(filepath.Dir(configPath), nomoinfo.OperatorNetworkPolicyKey),
		Log:                       ctrl.Log.WithName("nomothetes-info"),
	}))
}

// guardInfo adapts the admission guard to the publisher.
func guardInfo(g admission.Guard) nomoinfo.GuardFunc {
	return func(ctx context.Context) (nomoinfo.Guard, error) {
		r, err := g.Check(ctx)
		if err != nil {
			return nomoinfo.Guard{}, err
		}
		return r.Info(), nil
	}
}

// ciliumInfo adapts M0.03's Cilium facts, the ones the reconciler acts on,
// to the publisher. --validate-network-policy=false in the cilium-operator
// args has no cilium-config key, so a disabled validator is reported as
// validateNetworkPolicy "false" whatever cilium-config says. The setting
// published is the one the operator acts on, not cilium-config's raw value:
// when cilium-config says false but the validator is not disabled (a
// cilium-operator flag or CILIUM_VALIDATE_NETWORK_POLICY beats cilium-config),
// "true" is published. Any other raw value is published as read. The error
// is passed on as src returns it, nomoinfo.ErrCiliumConfigNotRead included.
func ciliumInfo(src controller.FactsSource) nomoinfo.CiliumFunc {
	return func(ctx context.Context) (nomoinfo.Cilium, error) {
		f, err := src.Facts(ctx)
		c := f.Cilium
		switch v, known := nomoinfo.ParseBool(c.Config.ValidateNetworkPolicy); {
		case f.ValidatorDisabled:
			c.Config.ValidateNetworkPolicy = "false"
		case known && !v:
			c.Config.ValidateNetworkPolicy = "true"
		}
		return c, err
	}
}

// publisherCilium is the publisher's CiliumFunc: its own CiliumFacts (a cache
// separate from the reconciler's) read through InfoFacts, so the error wraps
// nomoinfo.ErrCiliumConfigNotRead, and queryApiExposure is Unknown, whenever
// no enable-policy was read from a cilium-config that exists; then adapted by
// ciliumInfo.
func publisherCilium(r client.Reader, namespace string, ttl time.Duration) nomoinfo.CiliumFunc {
	return ciliumInfo(controller.FactsFunc(controller.NewCiliumFacts(r, namespace, ttl).InfoFacts))
}
