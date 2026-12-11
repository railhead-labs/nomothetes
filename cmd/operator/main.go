// Command nomothetes-operator is the per-cluster Nomothetes operator.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/controller"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/version"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses flags, loads the configuration and runs the manager until
// SIGTERM. It returns the process exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nomothetes-operator", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", opconfig.DefaultPath, "operator configuration file (ConfigMap nomothetes-config)")
	metricsAddr := fs.String("metrics-bind-address", controller.DefaultMetricsAddr, `metrics listen address; "0" disables it`)
	healthAddr := fs.String("health-probe-bind-address", controller.DefaultHealthAddr, `/healthz and /readyz listen address; "0" disables it`)
	leaderElect := fs.Bool("leader-elect", true, "use the leader Lease (one active replica)")
	showVersion := fs.Bool("version", false, "print the version and exit")
	zapOpts := zap.Options{}
	zapOpts.BindFlags(fs)
	// controller-runtime registers --kubeconfig only on flag.CommandLine;
	// on this FlagSet it binds the same variable ctrl.GetConfig reads.
	config.RegisterFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0 // -h or --help: the usage is printed, as with ExitOnError
		}
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "nomothetes-operator", version.Get())
		return 0
	}
	// controller-runtime keeps only the first logger set in a process
	// (pkg/log/deleg.go), so the setup logger comes from this run's own value,
	// not from ctrl.Log.
	runLog := zap.New(zap.UseFlagOptions(&zapOpts), zap.WriteTo(stderr))
	ctrl.SetLogger(runLog)
	logger := runLog.WithName("setup")

	cfg, err := opconfig.Load(*configPath)
	if err != nil {
		logger.Error(err, "loading the configuration failed")
		return 1
	}
	restCfg, err := ctrl.GetConfig()
	if err != nil {
		logger.Error(err, "no Kubernetes configuration")
		return 1
	}
	mgr, err := controller.NewManager(restCfg, cfg, controller.ManagerOptions{
		MetricsAddr: *metricsAddr, HealthAddr: *healthAddr, LeaderElection: *leaderElect,
	})
	if err != nil {
		logger.Error(err, "building the manager failed")
		return 1
	}
	// The guard is built here, not inside Setup, so M0.04's nomothetes-info
	// publisher can share it.
	guard := admission.NewGuard(mgr.GetClient(), cfg)
	if err := controller.Setup(mgr, controller.Options{Config: cfg, Guard: guard}); err != nil {
		logger.Error(err, "setting up the controllers failed")
		return 1
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		logger.Error(err, "adding the health check failed")
		return 1
	}
	if err := mgr.AddReadyzCheck("ping", healthz.Ping); err != nil {
		logger.Error(err, "adding the readiness check failed")
		return 1
	}
	if err := addInfoPublisher(mgr, cfg, *configPath, guard); err != nil {
		logger.Error(err, "adding the nomothetes-info publisher failed")
		return 1
	}
	logger.Info("starting", "version", version.Get().String(), "namespace", cfg.Namespace)
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		logger.Error(err, "the manager stopped")
		return 1
	}
	return 0
}
