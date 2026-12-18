package controller

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

func TestMetricsAreRegistered(t *testing.T) {
	childWrites.WithLabelValues("CiliumNetworkPolicy", "Primary", "create").Inc()
	driftCorrections.WithLabelValues("CiliumNetworkPolicy").Inc()
	probeResults.WithLabelValues("valid").Inc()
	// A failed assertion must not leave the global gauge at 1 for later tests.
	t.Cleanup(func() { guardBlocked.Set(0) })
	guardBlocked.Set(1)
	if got := testutil.ToFloat64(guardBlocked); got != 1 {
		t.Fatalf("guardBlocked = %v", got)
	}
	families, err := metrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"nomothetes_child_writes_total": false, "nomothetes_drift_corrections_total": false,
		"nomothetes_probe_results_total": false, "nomothetes_guard_blocked": false,
	}
	for _, f := range families {
		if _, ok := want[f.GetName()]; ok {
			want[f.GetName()] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("metric %s is not registered", name)
		}
	}
}
