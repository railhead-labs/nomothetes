package admission

import (
	"errors"
	"slices"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func fields(ms []Mismatch) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.String())
	}
	return out
}

func TestCompareIdenticalIsClean(t *testing.T) {
	for _, w := range mustExpected(t, opconfig.Default()) {
		if ms := Compare(w, w.Policy.DeepCopy(), w.Binding.DeepCopy()); len(ms) != 0 {
			t.Fatalf("%s: %v", w.Policy.Name, fields(ms))
		}
	}
}

func TestCompareMissing(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[2]
	got := fields(Compare(w, nil, nil))
	want := []string{"nomothetes-crd-guard: policy: missing", "nomothetes-crd-guard: binding: missing"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestCompareDefaultedFieldsAreEqual(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[0]
	p := w.Policy.DeepCopy()
	p.Spec.MatchConstraints.MatchPolicy = nil
	p.Spec.MatchConstraints.NamespaceSelector = nil
	p.Spec.MatchConstraints.ObjectSelector = nil
	p.Spec.MatchConstraints.ResourceRules[0].Scope = nil
	b := w.Binding.DeepCopy()
	b.Spec.MatchResources = &admissionregistrationv1.MatchResources{}
	if ms := Compare(w, p, b); len(ms) != 0 {
		t.Fatalf("defaulted fields must compare equal: %v", fields(ms))
	}
}

func TestCompareFindsEachWeakening(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[1]
	cases := map[string]struct {
		policy  func(*admissionregistrationv1.ValidatingAdmissionPolicy)
		binding func(*admissionregistrationv1.ValidatingAdmissionPolicyBinding)
	}{
		"nomothetes-children-guard: policy.failurePolicy: must be Fail": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.FailurePolicy = ptr.To(admissionregistrationv1.Ignore)
		}},
		"nomothetes-children-guard: policy.paramKind: must be unset": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.ParamKind = &admissionregistrationv1.ParamKind{APIVersion: "v1", Kind: "ConfigMap"}
		}},
		"nomothetes-children-guard: policy.matchConstraints: differs": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.MatchConstraints.ResourceRules[0].Resources = []string{"ciliumnetworkpolicies"}
		}},
		"nomothetes-children-guard: policy.celHash: differs": {policy: func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.Validations[0].Expression = "true"
		}},
		"nomothetes-children-guard: binding.validationActions: Deny not present": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Warn}
		}},
		"nomothetes-children-guard: binding.policyName: differs": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.PolicyName = "other"
		}},
		"nomothetes-children-guard: binding.paramRef: must be unset": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.ParamRef = &admissionregistrationv1.ParamRef{Name: "x"}
		}},
		"nomothetes-children-guard: binding.matchResources: narrowed": {binding: func(b *admissionregistrationv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.MatchResources = &admissionregistrationv1.MatchResources{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"guarded": "yes"}},
			}
		}},
	}
	for want, c := range cases {
		p, b := w.Policy.DeepCopy(), w.Binding.DeepCopy()
		if c.policy != nil {
			c.policy(p)
		}
		if c.binding != nil {
			c.binding(b)
		}
		if got := fields(Compare(w, p, b)); !slices.Equal(got, []string{want}) {
			t.Errorf("got %v, want [%s]", got, want)
		}
	}
}

// The CEL hash covers match conditions and variables, not only validations.
func TestCompareFindsCELChanges(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[1]
	cases := map[string]func(*admissionregistrationv1.ValidatingAdmissionPolicy){
		"matchCondition": func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.MatchConditions[0].Expression = "false"
		},
		"variable": func(p *admissionregistrationv1.ValidatingAdmissionPolicy) {
			p.Spec.Variables[0].Expression = `"system:serviceaccount:kube-system:someone-else"`
		},
	}
	for name, change := range cases {
		p := w.Policy.DeepCopy()
		change(p)
		want := []string{"nomothetes-children-guard: policy.celHash: differs"}
		if got := fields(Compare(w, p, w.Binding.DeepCopy())); !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

// A CEL hash that cannot be computed is a mismatch (fail closed): if both
// sides failed to the same placeholder, an edited expression would compare
// equal.
func TestCompareHashFailureIsAMismatch(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[0]
	orig := celSHA256
	t.Cleanup(func() { celSHA256 = orig })
	for name, failCall := range map[string]int{"both": 0, "live": 1, "want": 2} {
		calls := 0
		celSHA256 = func(v any) (string, error) {
			calls++
			if failCall == 0 || failCall == calls {
				return "", errors.New("injected hash failure")
			}
			return orig(v)
		}
		got := fields(Compare(w, w.Policy.DeepCopy(), w.Binding.DeepCopy()))
		if want := []string{"nomothetes-authorizer: policy.celHash: differs"}; !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}

func TestCompareAcceptsAuditBesideDeny(t *testing.T) {
	w := mustExpected(t, opconfig.Default())[0]
	b := w.Binding.DeepCopy()
	b.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny, admissionregistrationv1.Audit}
	if ms := Compare(w, w.Policy.DeepCopy(), b); len(ms) != 0 {
		t.Fatalf("Deny plus Audit must be accepted: %v", fields(ms))
	}
}
