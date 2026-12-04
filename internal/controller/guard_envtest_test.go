//go:build envtest

package controller

import (
	"context"
	"strings"
	"testing"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// pokeBinding creates or relabels the authorizer's binding, which must
// enqueue every MP and CMP. The binding names a policy that does not exist,
// so the API server enforces nothing.
func pokeBinding(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	b := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
	err := k8s.Get(ctx, client.ObjectKey{Name: admission.PolicyAuthorizer}, b)
	if apierrors.IsNotFound(err) {
		b = &admissionregistrationv1.ValidatingAdmissionPolicyBinding{
			ObjectMeta: metav1.ObjectMeta{Name: admission.PolicyAuthorizer},
			Spec: admissionregistrationv1.ValidatingAdmissionPolicyBindingSpec{
				PolicyName:        admission.PolicyAuthorizer,
				ValidationActions: []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny},
			},
		}
		if err := k8s.Create(ctx, b); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	b.Labels = map[string]string{"test.nomothetes.io/poke": time.Now().Format("150405.000000")}
	if err := k8s.Update(ctx, b); err != nil {
		t.Fatal(err)
	}
}

func TestGuardMissingBlocksEveryWrite(t *testing.T) {
	setGuard(nomoinfo.GuardMissing, admission.Mismatch{Policy: admission.PolicyChildrenGuard, Field: "binding.validationActions", Detail: "Deny not present"})
	defer setGuard(nomoinfo.GuardGuarded)
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonGuardMissing)
	if msg := condition(mp, v1alpha1.ConditionReady).Message; !strings.Contains(msg, "nomothetes-children-guard: binding.validationActions: Deny not present") {
		t.Fatalf("message = %q", msg)
	}
	time.Sleep(500 * time.Millisecond)
	if _, err := getCilium(ns, "api"); !isNotFound(err) {
		t.Fatal("nothing may be written while the guard is missing")
	}

	// Fixing the guard is seen through the binding watch, with no MP change.
	setGuard(nomoinfo.GuardGuarded)
	pokeBinding(t)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
}

func TestVAPWatchEnqueuesEveryPolicy(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

	setGuard(nomoinfo.GuardMissing, admission.Mismatch{Policy: admission.PolicyCRDGuard, Field: "policy.celHash"})
	defer func() {
		setGuard(nomoinfo.GuardGuarded)
		pokeBinding(t)
	}()
	// A VAP (not a binding) named like a Nomothetes policy. It matches a
	// resource nothing uses and has no binding, so it enforces nothing.
	vap := &admissionregistrationv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: admission.PolicyCRDGuard},
		Spec: admissionregistrationv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionregistrationv1.Fail),
			MatchConstraints: &admissionregistrationv1.MatchResources{ResourceRules: []admissionregistrationv1.NamedRuleWithOperations{{
				RuleWithOperations: admissionregistrationv1.RuleWithOperations{
					Operations: []admissionregistrationv1.OperationType{admissionregistrationv1.Create},
					Rule:       admissionregistrationv1.Rule{APIGroups: []string{"example.com"}, APIVersions: []string{"v1"}, Resources: []string{"widgets"}},
				},
			}}},
			Validations: []admissionregistrationv1.Validation{{Expression: "true"}},
		},
	}
	if err := k8s.Create(context.Background(), vap); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = k8s.Delete(context.Background(), vap) }()
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionFalse, v1alpha1.ReasonGuardMissing)
}

func TestUnguardedIsReadyWithItsOwnReason(t *testing.T) {
	setGuard(nomoinfo.GuardUnguarded)
	defer func() {
		setGuard(nomoinfo.GuardGuarded)
		pokeBinding(t)
	}()
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonUnguarded)
	mustGetCilium(t, ns, "api")
}
