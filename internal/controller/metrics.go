package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// Operator metrics, served with controller-runtime's own on the metrics port.
var (
	childWrites = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "nomothetes_child_writes_total",
		Help: "Child objects written by the operator, by kind, role and operation (create, update, adopt, delete).",
	}, []string{"kind", "role", "op"})
	driftCorrections = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "nomothetes_drift_corrections_total",
		Help: "Drifted children the operator rewrote, by kind.",
	}, []string{"kind"})
	probeResults = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "nomothetes_probe_results_total",
		Help: "Cilium probe outcomes: valid, invalid or timeout.",
	}, []string{"result"})
	guardBlocked = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "nomothetes_guard_blocked",
		Help: "1 while the admission guard blocks every write (GuardMissing), else 0.",
	})
)

func init() {
	metrics.Registry.MustRegister(childWrites, driftCorrections, probeResults, guardBlocked)
}
