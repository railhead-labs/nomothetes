package controller

import (
	"context"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// A guard state other than Guarded or Unguarded blocks the pass (fail
// closed), and the status it writes must say why: Ready=False GuardMissing
// with the guard's message, whatever the state is called.
func TestReconcileReportsEveryBlockedGuardState(t *testing.T) {
	s, err := Scheme()
	if err != nil {
		t.Fatal(err)
	}
	for name, state := range map[string]nomoinfo.GuardState{"zero value": "", "unrecognised": "Degraded"} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&v1alpha1.ManagedPolicy{}).Build()
			now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
			r := &Reconciler{
				kind: v1alpha1.KindManagedPolicy, cache: c, reader: c, cfg: opconfig.Default(),
				guard: admission.GuardFunc(func(context.Context) (admission.GuardResult, error) {
					return admission.GuardResult{State: state}, nil
				}),
				drift: newDriftTracker(DriftWindow), now: func() time.Time { return now }, poll: time.Second,
			}
			ctx := context.Background()
			key := types.NamespacedName{Namespace: "shop", Name: "api"}
			if err := c.Create(ctx, &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: key}); err != nil {
				t.Fatal(err)
			}
			mp := &v1alpha1.ManagedPolicy{}
			if err := c.Get(ctx, key, mp); err != nil {
				t.Fatal(err)
			}
			got := meta.FindStatusCondition(mp.Status.Conditions, v1alpha1.ConditionReady)
			want := mismatchText(nil)
			if got == nil || got.Status != metav1.ConditionFalse || got.Reason != v1alpha1.ReasonGuardMissing || got.Message != want {
				t.Fatalf("Ready = %+v, want False %s (%s)", got, v1alpha1.ReasonGuardMissing, want)
			}
			if a := meta.FindStatusCondition(mp.Status.Conditions, v1alpha1.ConditionApplied); a != nil {
				t.Fatalf("a blocked pass decides no Applied, got %+v", a)
			}
		})
	}
}

// The operator adds no finalizer, so a deleted policy usually reaches
// Reconcile as NotFound, with no uid. Its drift tracker entry must go then,
// and also when the name comes back with a new uid (deleted and re-created
// between two passes): per-policy state in memory must not outlive the
// policy.
func TestReconcileReleasesPerPolicyState(t *testing.T) {
	s, err := Scheme()
	if err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&v1alpha1.ManagedPolicy{}).Build()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	r := &Reconciler{
		kind: v1alpha1.KindManagedPolicy, cache: c, reader: c, cfg: opconfig.Default(),
		guard: admission.GuardFunc(func(context.Context) (admission.GuardResult, error) {
			return admission.GuardResult{State: nomoinfo.GuardGuarded}, nil
		}),
		drift: newDriftTracker(DriftWindow), now: func() time.Time { return now }, poll: time.Second,
	}
	key := types.NamespacedName{Namespace: "shop", Name: "api"}
	req := ctrl.Request{NamespacedName: key}
	ctx := context.Background()
	// A suspended MP ends the pass before any child is read, which keeps the
	// test to the policy object itself.
	create := func(uid types.UID) *v1alpha1.ManagedPolicy {
		mp := &v1alpha1.ManagedPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace, UID: uid},
			Spec:       v1alpha1.ManagedPolicySpec{Suspend: true},
		}
		if err := c.Create(ctx, mp); err != nil {
			t.Fatal(err)
		}
		return mp
	}

	first := create("u1")
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	r.drift.add("u1", now) // a correction of the first policy
	r.markWritten(first, "h1")

	// Deleted and re-created under the same name before the next pass.
	if err := c.Delete(ctx, first); err != nil {
		t.Fatal(err)
	}
	create("u2")
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.drift.byUID["u1"]; ok {
		t.Fatal("the deleted policy's tracker entry must go when its name names a new uid")
	}
	if n := r.drift.count("u2", now); n != 0 {
		t.Fatalf("the re-created policy must start clean: count = %d", n)
	}

	// Deleted for good: NotFound releases everything kept for the name.
	if err := c.Delete(ctx, &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(ctx, req); err != nil {
		t.Fatal(err)
	}
	if len(r.drift.byUID) != 0 || len(r.drift.uidOf) != 0 {
		t.Fatalf("after NotFound: byUID = %v, uidOf = %v, want both empty", r.drift.byUID, r.drift.uidOf)
	}
	if len(r.written) != 0 {
		t.Fatalf("after NotFound: written = %v, want empty", r.written)
	}
}
