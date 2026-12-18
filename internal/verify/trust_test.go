package verify

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// statusPolicy is a policy at generation 4 whose status the operator wrote.
func statusPolicy() *v1alpha1.ManagedPolicy {
	p := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", Generation: 4,
		ManagedFields: []metav1.ManagedFieldsEntry{
			{Manager: "nomothetes-cli", Operation: metav1.ManagedFieldsOperationApply},
			{Manager: v1alpha1.FieldManagerOperator, Operation: metav1.ManagedFieldsOperationUpdate, Subresource: "status"},
		}}}
	p.Status.ObservedGeneration = 4
	p.Status.Conditions = []metav1.Condition{
		{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonReady, ObservedGeneration: 4},
		{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonAccepted, ObservedGeneration: 4},
	}
	return p
}

func TestStatusTrusted(t *testing.T) {
	if ok, why := StatusTrusted(statusPolicy()); !ok {
		t.Fatalf("operator-written current status must be trusted: %s", why)
	}
	cases := map[string]struct {
		mutate func(p *v1alpha1.ManagedPolicy)
		want   string
	}{
		"foreign status writer": {func(p *v1alpha1.ManagedPolicy) {
			p.ManagedFields = append(p.ManagedFields, metav1.ManagedFieldsEntry{Manager: "kubectl-edit", Subresource: "status"})
		}, `field manager "kubectl-edit"`},
		"never written": {func(p *v1alpha1.ManagedPolicy) { p.ManagedFields = p.ManagedFields[:1] }, "has not written status"},
		"stale status":  {func(p *v1alpha1.ManagedPolicy) { p.Status.ObservedGeneration = 3 }, "status.observedGeneration 3"},
		"stale condition": {func(p *v1alpha1.ManagedPolicy) { p.Status.Conditions[1].ObservedGeneration = 3 },
			"condition Accepted has observedGeneration 3"},
		"no conditions": {func(p *v1alpha1.ManagedPolicy) { p.Status.Conditions = nil }, "no conditions"},
	}
	for name, c := range cases {
		p := statusPolicy()
		c.mutate(p)
		ok, why := StatusTrusted(p)
		if ok || !strings.Contains(why, c.want) {
			t.Errorf("%s: StatusTrusted = %v, %q; want false with %q", name, ok, why, c.want)
		}
	}
}
