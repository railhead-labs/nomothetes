//go:build envtest

package controller

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/healthz"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func httpGet(url string) (int, string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), err
}

// TestManagerHealthMetricsAndLeaderElection starts a second manager (no
// controllers) with leader election, health and metrics, as cmd/operator does.
func TestManagerHealthMetricsAndLeaderElection(t *testing.T) {
	ctx := context.Background()
	// envtest cannot delete namespaces, so a second run in the same process
	// (go test -count=2) finds this one.
	if err := k8s.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.DefaultNamespace}}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
	metricsAddr, healthAddr := freeAddr(t), freeAddr(t)
	mgr, err := NewManager(restCfg, opconfig.Default(), ManagerOptions{MetricsAddr: metricsAddr, HealthAddr: healthAddr, LeaderElection: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddReadyzCheck("ping", healthz.Ping); err != nil {
		t.Fatal(err)
	}
	mctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- mgr.Start(mctx) }()
	stopped := false
	defer func() {
		if !stopped {
			cancel()
			if err := <-done; err != nil {
				t.Logf("manager stopped with %v", err)
			}
		}
	}()

	leaseKey := types.NamespacedName{Namespace: v1alpha1.DefaultNamespace, Name: v1alpha1.LeaderElectionID}
	eventually(t, 30*time.Second, func() error {
		l := &coordinationv1.Lease{}
		if err := k8s.Get(ctx, leaseKey, l); err != nil {
			return err
		}
		if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity == "" {
			return fmt.Errorf("lease not held yet")
		}
		return nil
	})
	for _, path := range []string{"/healthz", "/readyz"} {
		eventually(t, waitShort, func() error {
			code, _, err := httpGet("http://" + healthAddr + path)
			if err != nil || code != http.StatusOK {
				return fmt.Errorf("GET %s = %d %v", path, code, err)
			}
			return nil
		})
	}
	eventually(t, waitShort, func() error {
		code, body, err := httpGet("http://" + metricsAddr + "/metrics")
		if err != nil || code != http.StatusOK || !strings.Contains(body, "nomothetes_guard_blocked") {
			return fmt.Errorf("GET /metrics = %d %v", code, err)
		}
		return nil
	})

	// ReleaseOnCancel: stopping the manager clears the holder at once, so a
	// new pod does not wait for the lease to expire.
	cancel()
	err = <-done
	stopped = true
	if err != nil {
		t.Fatalf("manager stopped with %v", err)
	}
	l := &coordinationv1.Lease{}
	if err := k8s.Get(ctx, leaseKey, l); err != nil {
		t.Fatal(err)
	}
	if l.Spec.HolderIdentity != nil && *l.Spec.HolderIdentity != "" {
		t.Fatalf("lease still held by %q after cancel", *l.Spec.HolderIdentity)
	}
}
