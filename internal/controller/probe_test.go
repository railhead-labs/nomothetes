package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// TestProbeRefusedByTheRenderer covers a primary update whose probe
// render.Probe refuses. M0.02 keeps rendered primaries from getting here, so
// the children are built by hand. A retry cannot fix an InvalidSpec, so the
// pass must end with Applied=False InvalidSpec and lastFailure, and no error:
// controller-runtime retries an error with back-off, for ever. The next pass
// must not write the refused content either. Any other Probe error is still
// returned.
func TestProbeRefusedByTheRenderer(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	newMP := func() *v1alpha1.ManagedPolicy {
		return &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", UID: "mp-uid", Generation: 2}}
	}
	// The live primary is owned by the MP and holds older content, so the
	// rendered child is an update that needs a probe.
	live := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}})
	live.SetUID("cnp-uid")
	live.SetOwnerReferences([]metav1.OwnerReference{{
		APIVersion: v1alpha1.GroupVersion.String(), Kind: v1alpha1.KindManagedPolicy,
		Name: "api", UID: "mp-uid", Controller: ptr.To(true),
	}})
	puts := 0 // real PUTs; a Strict dry-run PUT is not counted
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(_ context.Context, _ client.WithWatch, _ client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
			live.DeepCopyInto(obj.(*unstructured.Unstructured))
			return nil
		},
		// The server stores the body as sent; nothing is kept.
		Update: func(_ context.Context, _ client.WithWatch, _ client.Object, opts ...client.UpdateOption) error {
			o := &client.UpdateOptions{}
			o.ApplyOptions(opts)
			if len(o.DryRun) == 0 {
				puts++
			}
			return nil
		},
	}).Build()
	r := &Reconciler{
		reader: c, writer: c, cfg: opconfig.Default(), drift: newDriftTracker(DriftWindow),
		now: func() time.Time { return now }, poll: time.Second,
	}
	facts := Facts{Cilium: nomoinfo.Cilium{OperatorLeaseHeld: true}}

	t.Run("InvalidSpec stops without an error and is never written", func(t *testing.T) {
		mp := newMP()
		// A rule with no selector: Probe cannot make it select nothing.
		ch := &render.Child{Role: v1alpha1.RolePrimary, Object: cnpObj(map[string]any{"ingress": []any{map[string]any{}}}), RenderedHash: "h1"}
		// Two passes: the second sees the status the first one wrote.
		for pass := 1; pass <= 2; pass++ {
			co, err := r.writeChild(context.Background(), mp, ch, facts, now)
			if err != nil {
				t.Fatalf("pass %d: writeChild returned %q; controller-runtime would retry it with back-off", pass, err)
			}
			if puts != 0 {
				t.Fatalf("pass %d wrote the refused content: %d real PUT(s)", pass, puts)
			}
			if co.applyErr == nil || co.applyErr.Reason != v1alpha1.ReasonInvalidSpec || co.held || co.requeue != 0 {
				t.Fatalf("pass %d: outcome = %+v, want applyErr InvalidSpec, not held, no requeue", pass, co)
			}
			o := &outcome{guard: nomoinfo.GuardGuarded}
			r.summarise(mp, o, []*childOutcome{co}, false, now)
			setStatus(mp, o, now)
		}
		applied := meta.FindStatusCondition(mp.Status.Conditions, v1alpha1.ConditionApplied)
		if applied == nil || applied.Status != metav1.ConditionFalse || applied.Reason != v1alpha1.ReasonInvalidSpec {
			t.Fatalf("Applied = %+v", applied)
		}
		if f := mp.Status.LastFailure; f == nil || f.Reason != v1alpha1.ReasonInvalidSpec || !strings.HasPrefix(f.Message, "spec.resource.spec: ") {
			t.Fatalf("lastFailure = %+v", f)
		}
	})

	t.Run("any other error is returned", func(t *testing.T) {
		obj := cnpObj(map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}})
		obj.SetAPIVersion("example.com/v1")
		obj.SetKind("Widget")
		ch := &render.Child{Role: v1alpha1.RolePrimary, Object: obj, RenderedHash: "h2"}
		if _, err := r.writeChild(context.Background(), newMP(), ch, facts, now); err == nil || render.IsInvalidSpec(err) {
			t.Fatalf("writeChild error = %v, want a plain error for a retry", err)
		}
	})
}
