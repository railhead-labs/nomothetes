package admission

import (
	"slices"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/internal/canon"
)

// Compare returns every mismatch between want and the live objects. A nil
// live object is a "missing" mismatch. It compares policyName,
// validationActions (must include Deny), the full matchResources and
// matchConstraints after defaulting, failurePolicy (must be Fail), that no
// paramKind or paramRef is set, and a hash of every CEL expression, variable
// and matchCondition. Messages, labels and auditAnnotations are not compared.
func Compare(want Expected, livePolicy *admissionregistrationv1.ValidatingAdmissionPolicy, liveBinding *admissionregistrationv1.ValidatingAdmissionPolicyBinding) []Mismatch {
	name := want.Policy.Name
	var out []Mismatch
	add := func(field, detail string) { out = append(out, Mismatch{Policy: name, Field: field, Detail: detail}) }

	if livePolicy == nil {
		add("policy", "missing")
	} else {
		ls, ws := livePolicy.Spec, want.Policy.Spec
		if ls.FailurePolicy == nil || *ls.FailurePolicy != admissionregistrationv1.Fail {
			add("policy.failurePolicy", "must be Fail")
		}
		if ls.ParamKind != nil {
			add("policy.paramKind", "must be unset")
		}
		if !equality.Semantic.DeepEqual(defaulted(ls.MatchConstraints), defaulted(ws.MatchConstraints)) {
			add("policy.matchConstraints", "differs")
		}
		// A hash that cannot be computed is a mismatch (fail closed).
		liveHash, liveErr := celHash(ls)
		wantHash, wantErr := celHash(ws)
		if liveErr != nil || wantErr != nil || liveHash != wantHash {
			add("policy.celHash", "differs")
		}
	}

	if liveBinding == nil {
		add("binding", "missing")
		return out
	}
	lb := liveBinding.Spec
	if lb.PolicyName != name {
		add("binding.policyName", "differs")
	}
	if !slices.Contains(lb.ValidationActions, admissionregistrationv1.Deny) {
		add("binding.validationActions", "Deny not present")
	}
	if lb.ParamRef != nil {
		add("binding.paramRef", "must be unset")
	}
	if lb.MatchResources != nil && !equality.Semantic.DeepEqual(defaulted(lb.MatchResources), defaulted(&admissionregistrationv1.MatchResources{})) {
		add("binding.matchResources", "narrowed")
	}
	return out
}

// defaulted returns a copy of m with the API server's defaults applied:
// matchPolicy Equivalent, empty namespace and object selectors, rule scope "*".
func defaulted(m *admissionregistrationv1.MatchResources) *admissionregistrationv1.MatchResources {
	if m == nil {
		m = &admissionregistrationv1.MatchResources{}
	}
	c := m.DeepCopy()
	if c.MatchPolicy == nil {
		c.MatchPolicy = ptr.To(admissionregistrationv1.Equivalent)
	}
	if c.NamespaceSelector == nil {
		c.NamespaceSelector = &metav1.LabelSelector{}
	}
	if c.ObjectSelector == nil {
		c.ObjectSelector = &metav1.LabelSelector{}
	}
	for _, rules := range [][]admissionregistrationv1.NamedRuleWithOperations{c.ResourceRules, c.ExcludeResourceRules} {
		for i := range rules {
			if rules[i].Scope == nil {
				rules[i].Scope = ptr.To(admissionregistrationv1.AllScopes)
			}
		}
	}
	return c
}

// celSHA256 is canon.SHA256. Tests replace it to inject a hashing failure.
var celSHA256 = canon.SHA256

type celExpr struct {
	Name       string `json:"name,omitempty"`
	Expression string `json:"expression"`
}

// celHash is the canonical sha256 of every CEL expression in spec: match
// conditions and variables with their names, validations with their
// expression and messageExpression, in order. Compare counts an error as a
// mismatch.
func celHash(spec admissionregistrationv1.ValidatingAdmissionPolicySpec) (string, error) {
	var mc, vars, vals []celExpr
	for _, c := range spec.MatchConditions {
		mc = append(mc, celExpr{Name: c.Name, Expression: c.Expression})
	}
	for _, x := range spec.Variables {
		vars = append(vars, celExpr{Name: x.Name, Expression: x.Expression})
	}
	for _, x := range spec.Validations {
		vals = append(vals, celExpr{Expression: x.Expression}, celExpr{Name: "messageExpression", Expression: x.MessageExpression})
	}
	return celSHA256(map[string]any{"matchConditions": mc, "variables": vars, "validations": vals})
}
