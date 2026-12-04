//go:build envtest

package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/render"
)

// --- helpers first used here; the T10 and T11 tests use them too. T11's
// file adds waitEvent and waitApp. ---

// pause stops validation. When it returns, no validation is in progress.
// It returns the function that resumes validation.
func (v *fakeValidator) pause() func() {
	v.mu.Lock()
	v.paused.Store(true)
	v.mu.Unlock()
	return func() { v.paused.Store(false) }
}

// readyPrimary creates an MP with resource app=api and waits until it is Ready.
func readyPrimary(t *testing.T, ns string) *unstructured.Unstructured {
	t.Helper()
	createMP(t, ns, "api", cnpSpec("api"), nil)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	return mustGetCilium(t, ns, "api")
}

func setResource(t *testing.T, ns string, spec map[string]any) {
	t.Helper()
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", spec))
	})
}

// selectorApp returns spec.endpointSelector.matchLabels.app of a CNP.
func selectorApp(u *unstructured.Unstructured) string {
	v, _, _ := unstructured.NestedString(u.Object, "spec", "endpointSelector", "matchLabels", "app")
	return v
}

// createCNP creates a CNP directly, as a human would.
func createCNP(t *testing.T, ns, name string, spec map[string]any, labels map[string]string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{Object: embedded("CiliumNetworkPolicy", name, spec)}
	u.SetNamespace(ns)
	u.SetLabels(labels)
	if err := k8s.Create(context.Background(), u); err != nil {
		t.Fatalf("create CNP: %v", err)
	}
	return u
}

// editCNPSpec rewrites a CNP's spec as an admin (no admission in envtest),
// retrying on conflict.
func editCNPSpec(t *testing.T, ns, name string, spec map[string]any) {
	t.Helper()
	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, name)
		if err != nil {
			return err
		}
		u.Object["spec"] = spec
		return k8s.Update(context.Background(), u)
	})
}

func TestUpdateGoesThroughTheProbe(t *testing.T) {
	ns := newNamespace(t)
	readyPrimary(t, ns)

	resume := validator.pause()
	defer resume()
	setResource(t, ns, cnpSpec("api-v2"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionAccepted, metav1.ConditionUnknown, v1alpha1.ReasonPending)
	if r := condition(mp, v1alpha1.ConditionReady); r.Status != metav1.ConditionFalse || r.Reason != v1alpha1.ReasonNotAccepted {
		t.Fatalf("Ready while the probe is pending = %+v", r)
	}

	probe := mustGetCilium(t, ns, render.ProbeName("api"))
	if probe.GetAnnotations()[AnnotationProbeFor] != rendered(t, mp).Primary.RenderedHash {
		t.Fatalf("probe-for = %q", probe.GetAnnotations()[AnnotationProbeFor])
	}
	if metav1.GetControllerOf(probe) == nil || metav1.GetControllerOf(probe).UID != mp.UID {
		t.Fatal("the probe must carry the controller ownerReference, so GC removes it with the MP")
	}
	if !hasProbePair(probe) {
		t.Fatalf("the probe selector must carry the unsatisfiable pair on %s: %v", render.ProbeSelectorKey, probe.Object["spec"])
	}
	if app := selectorApp(mustGetCilium(t, ns, "api")); app != "api" {
		t.Fatalf("the enforced child changed before validation: app=%q", app)
	}

	resume()
	mp = waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	if app := selectorApp(mustGetCilium(t, ns, "api")); app != "api-v2" {
		t.Fatalf("primary after a valid probe: app=%q", app)
	}
	waitGone(t, ns, render.ProbeName("api"))
	if c := mp.Status.Children[0]; c.ValidatedHash != c.RenderedHash || c.Verdict != v1alpha1.VerdictValid {
		t.Fatalf("child status = %+v", c)
	}
}

// hasProbePair reports whether the endpointSelector holds In [x] and
// DoesNotExist on render.ProbeSelectorKey, which together match nothing.
func hasProbePair(u *unstructured.Unstructured) bool {
	exprs, _, _ := unstructured.NestedSlice(u.Object, "spec", "endpointSelector", "matchExpressions")
	in, absent := false, false
	for _, e := range exprs {
		m, _ := e.(map[string]any)
		if m["key"] != render.ProbeSelectorKey {
			continue
		}
		switch m["operator"] {
		case "In":
			vals, _ := m["values"].([]any)
			in = len(vals) == 1 && vals[0] == render.ProbeSelectorValue
		case "DoesNotExist":
			absent = true
		}
	}
	return in && absent
}

func TestInvalidUpdateLeavesTheChildUntouched(t *testing.T) {
	ns := newNamespace(t)
	before := readyPrimary(t, ns)

	bad := cnpSpec("api-v2")
	bad["description"] = "invalid"
	setResource(t, ns, bad)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionAccepted, metav1.ConditionFalse, v1alpha1.ReasonChildInvalid)
	if r := condition(mp, v1alpha1.ConditionReady); r.Reason != v1alpha1.ReasonNotAccepted {
		t.Fatalf("Ready = %+v", r)
	}
	waitGone(t, ns, render.ProbeName("api"))
	after := mustGetCilium(t, ns, "api")
	if after.GetGeneration() != before.GetGeneration() || selectorApp(after) != "api" {
		t.Fatalf("the enforced child changed: generation %d -> %d, app=%q", before.GetGeneration(), after.GetGeneration(), selectorApp(after))
	}
	if f := mp.Status.LastFailure; f == nil || f.Reason != v1alpha1.ReasonChildInvalid || f.Generation != mp.Generation {
		t.Fatalf("lastFailure = %+v", f)
	}

	// The rejected content is not probed again on every reconcile. A repeated
	// probe lives only a few hundred milliseconds, so look throughout the second.
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if _, err := getCilium(ns, render.ProbeName("api")); !isNotFound(err) {
			t.Fatal("a known-invalid update must not be probed again")
		}
	}

	// A fix goes through the probe and lands.
	setResource(t, ns, cnpSpec("api-v3"))
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	if app := selectorApp(mustGetCilium(t, ns, "api")); app != "api-v3" {
		t.Fatalf("primary after the fix: app=%q", app)
	}
	mp = getMP(t, ns, "api")
	if mp.Status.LastFailure == nil {
		t.Fatal("lastFailure must survive the later success")
	}
}

// Design §16.3 item 2: a probe that gets no Valid condition while the
// validator is on stays Pending and the child is not written.
func TestProbeTimeoutKeepsTheChild(t *testing.T) {
	ns := newNamespace(t)
	before := readyPrimary(t, ns)
	defer validator.pause()()

	setResource(t, ns, cnpSpec("api-v2"))
	eventually(t, waitShort, func() error {
		mp := getMP(t, ns, "api")
		c := condition(mp, v1alpha1.ConditionAccepted)
		if c == nil || c.Reason != v1alpha1.ReasonPending || !strings.Contains(c.Message, "no Valid condition") {
			return fmt.Errorf("Accepted = %+v", c)
		}
		return nil
	})
	waitGone(t, ns, render.ProbeName("api"))
	if after := mustGetCilium(t, ns, "api"); after.GetGeneration() != before.GetGeneration() {
		t.Fatal("a timed-out probe must not let the update through")
	}
}

func TestValidatorOffWritesWithoutAProbe(t *testing.T) {
	restore := setCiliumConfig(t, "validate-network-policy", "false")
	defer restore()
	defer validator.pause()()

	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonAppliedUnverified)
	if a := condition(mp, v1alpha1.ConditionAccepted); a.Status != metav1.ConditionUnknown || a.Reason != v1alpha1.ReasonNotValidated {
		t.Fatalf("Accepted = %+v", a)
	}
	setResource(t, ns, cnpSpec("api-v2"))
	eventually(t, waitShort, func() error {
		if app := selectorApp(mustGetCilium(t, ns, "api")); app != "api-v2" {
			return fmt.Errorf("app=%q", app)
		}
		return nil
	})
	if _, err := getCilium(ns, render.ProbeName("api")); !isNotFound(err) {
		t.Fatal("no probe may be created while the validator is off")
	}

	// A hand edit of a child the validator never checked is drift, not an
	// update: drift: Report reports it and leaves the child alone. Wait for
	// the Report pass first, or the edit races the generation change.
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) { m.Spec.Drift = v1alpha1.DriftReport })
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonAppliedUnverified)
	editCNPSpec(t, ns, "api", cnpSpec("hand-edited"))
	waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionTrue, v1alpha1.ReasonDriftDetected)
	if app := selectorApp(mustGetCilium(t, ns, "api")); app != "hand-edited" {
		t.Fatalf("drift: Report must not rewrite an unvalidated child, app = %q", app)
	}
}

// DESIGN DEVIATION: without a cilium-operator leader nothing writes Valid,
// so an update waits instead of going through unvalidated.
func TestOperatorWithoutLeaseHoldsTheUpdate(t *testing.T) {
	ns := newNamespace(t)
	before := readyPrimary(t, ns)
	restore := expireCiliumLease(t)
	defer restore()

	setResource(t, ns, cnpSpec("api-v2"))
	eventually(t, waitShort, func() error {
		c := condition(getMP(t, ns, "api"), v1alpha1.ConditionAccepted)
		if c == nil || c.Reason != v1alpha1.ReasonPending || !strings.Contains(c.Message, "leader lease") {
			return fmt.Errorf("Accepted = %+v", c)
		}
		return nil
	})
	if after := mustGetCilium(t, ns, "api"); after.GetGeneration() != before.GetGeneration() {
		t.Fatal("the update must wait for the cilium-operator")
	}
	if _, err := getCilium(ns, render.ProbeName("api")); !isNotFound(err) {
		t.Fatal("no probe while the cilium-operator is down")
	}
}

func TestSweeperRemovesOldProbes(t *testing.T) {
	ns := newNamespace(t)
	managed := map[string]string{v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue}
	stale := createCNP(t, ns, "old-nmt-probe", cnpSpec("x"), managed)
	other := createCNP(t, ns, "keep", cnpSpec("x"), managed)
	time.Sleep(2100 * time.Millisecond) // creationTimestamp has one-second precision
	fresh := createCNP(t, ns, "new-nmt-probe", cnpSpec("x"), managed)

	cfg := *testCfg
	cfg.Reconcile.ProbeMaxAge = metav1.Duration{Duration: 2 * time.Second}
	now := func() time.Time { return fresh.GetCreationTimestamp().Add(time.Second) }
	s := &ProbeSweeper{reader: k8s, writer: k8s, cfg: &cfg, now: now}
	n, err := s.Sweep(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatalf("deleted %d probes, want at least 1", n)
	}
	waitGone(t, ns, stale.GetName())
	if _, err := getCilium(ns, fresh.GetName()); err != nil {
		t.Fatalf("a probe younger than ProbeMaxAge must survive: %v", err)
	}
	if _, err := getCilium(ns, other.GetName()); err != nil {
		t.Fatalf("a non-probe child must survive: %v", err)
	}
}

// expireCiliumLease moves the cilium-operator Lease renewal into the past.
func expireCiliumLease(t *testing.T) func() {
	t.Helper()
	set := func(renew time.Time) {
		eventually(t, waitShort, func() error {
			l := &coordinationv1.Lease{}
			if err := k8s.Get(context.Background(), types.NamespacedName{Namespace: ciliumNS, Name: CiliumOperatorLease}, l); err != nil {
				return err
			}
			l.Spec.RenewTime = &metav1.MicroTime{Time: renew}
			return k8s.Update(context.Background(), l)
		})
	}
	set(time.Now().Add(-48 * time.Hour))
	return func() { set(time.Now()) }
}
