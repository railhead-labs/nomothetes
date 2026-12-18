//go:build envtest

package controller

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// waitEvent waits for an events.k8s.io Event with the reason about the MP.
func waitEvent(t *testing.T, ns, name, reason string) {
	t.Helper()
	eventually(t, waitShort, func() error {
		list := &eventsv1.EventList{}
		if err := k8s.List(context.Background(), list, client.InNamespace(ns)); err != nil {
			return err
		}
		for _, e := range list.Items {
			if e.Reason == reason && e.Regarding.Name == name && e.Regarding.Kind == v1alpha1.KindManagedPolicy {
				return nil
			}
		}
		return fmt.Errorf("no %s event among %d", reason, len(list.Items))
	})
}

// waitApp waits until the child's selector app label has the given value.
func waitApp(t *testing.T, ns, name, app string) {
	t.Helper()
	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, name)
		if err != nil {
			return err
		}
		if got := selectorApp(u); got != app {
			return fmt.Errorf("app = %q, want %q", got, app)
		}
		return nil
	})
}

func TestDriftIsCorrected(t *testing.T) {
	ns := newNamespace(t)
	readyPrimary(t, ns)
	editCNPSpec(t, ns, "api", cnpSpec("hand-edited"))
	waitApp(t, ns, "api", "api")

	var mp *v1alpha1.ManagedPolicy
	eventually(t, waitShort, func() error {
		mp = getMP(t, ns, "api")
		if mp.Status.Drift == nil || mp.Status.Drift.Corrections1h != 1 {
			return fmt.Errorf("drift = %+v", mp.Status.Drift)
		}
		return nil
	})
	d := mp.Status.Drift
	if d.DetectedAt == nil || !slices.Contains(d.Paths, "spec.endpointSelector.matchLabels.app") {
		t.Fatalf("drift status = %+v", d)
	}
	if len(d.FieldManagers) == 0 || slices.Contains(d.FieldManagers, v1alpha1.FieldManagerOperator) {
		t.Fatalf("fieldManagers = %v: the editor's manager name, never the operator's", d.FieldManagers)
	}
	waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionFalse, v1alpha1.ReasonNoDrift)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	waitEvent(t, ns, "api", EventDriftCorrected)
}

func TestDriftFightStopsCorrecting(t *testing.T) {
	ns := newNamespace(t)
	readyPrimary(t, ns)
	limit := int(testCfg.Reconcile.DriftFightCorrections)
	for i := range limit {
		editCNPSpec(t, ns, "api", cnpSpec(fmt.Sprintf("fight-%d", i)))
		waitApp(t, ns, "api", "api")
	}
	editCNPSpec(t, ns, "api", cnpSpec("fight-last"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonDriftFight)
	if c := condition(mp, v1alpha1.ConditionDrifted); c.Status != metav1.ConditionTrue || c.Reason != v1alpha1.ReasonDriftFight {
		t.Fatalf("Drifted = %+v", c)
	}
	if mp.Status.Drift == nil || int(mp.Status.Drift.Corrections1h) != limit {
		t.Fatalf("drift = %+v", mp.Status.Drift)
	}
	if f := mp.Status.LastFailure; f == nil || f.Reason != v1alpha1.ReasonDriftFight {
		t.Fatalf("lastFailure = %+v", f)
	}
	// The deciding pass wrote nothing, so nothing requeues: force one more pass.
	touch(t, ns, "api")
	time.Sleep(time.Second)
	if app := selectorApp(mustGetCilium(t, ns, "api")); app != "fight-last" {
		t.Fatalf("correction must stop during a DriftFight, app = %q", app)
	}
}

func TestDriftReportOnlyReports(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) { m.Spec.Drift = v1alpha1.DriftReport })
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	editCNPSpec(t, ns, "api", cnpSpec("hand-edited"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionTrue, v1alpha1.ReasonDriftDetected)
	if r := condition(mp, v1alpha1.ConditionReady); r.Status != metav1.ConditionFalse || r.Reason != v1alpha1.ReasonDriftDetected {
		t.Fatalf("Ready = %+v", r)
	}
	if mp.Status.Drift == nil || !slices.Contains(mp.Status.Drift.Paths, "spec.endpointSelector.matchLabels.app") || mp.Status.Drift.Corrections1h != 0 {
		t.Fatalf("drift = %+v", mp.Status.Drift)
	}
	// The deciding pass wrote nothing, so nothing requeues: force one more pass.
	touch(t, ns, "api")
	time.Sleep(time.Second)
	if app := selectorApp(mustGetCilium(t, ns, "api")); app != "hand-edited" {
		t.Fatal("drift: Report must not rewrite the child")
	}

	// A generation change writes the child even in Report mode. Toggling
	// suspend changes the generation but not the rendered content.
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) { m.Spec.Suspend = true })
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonSuspended)
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) { m.Spec.Suspend = false })
	waitApp(t, ns, "api", "api")
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
}

func TestSuspendStopsWrites(t *testing.T) {
	ns := newNamespace(t)
	readyPrimary(t, ns)
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Suspend = true
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", cnpSpec("api-v2")))
	})
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonSuspended)
	// api-v2 is held back while suspended. A write would land within a pass
	// or two, so look throughout a second.
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if app := selectorApp(mustGetCilium(t, ns, "api")); app != "api" {
			t.Fatalf("a suspended MP must not write its new content, app = %q", app)
		}
	}
	editCNPSpec(t, ns, "api", cnpSpec("hand-edited"))
	time.Sleep(time.Second)
	if app := selectorApp(mustGetCilium(t, ns, "api")); app != "hand-edited" {
		t.Fatalf("a suspended MP must not write its children, app = %q", app)
	}

	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) { m.Spec.Suspend = false })
	waitApp(t, ns, "api", "api-v2")
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
}
