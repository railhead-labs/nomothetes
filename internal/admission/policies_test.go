package admission

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"

	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func mustExpected(t *testing.T, cfg *opconfig.Config) []Expected {
	t.Helper()
	want, err := ExpectedObjects(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return want
}

func variable(t *testing.T, spec admissionregistrationv1.ValidatingAdmissionPolicySpec, name string) string {
	t.Helper()
	for _, v := range spec.Variables {
		if v.Name == name {
			return v.Expression
		}
	}
	t.Fatalf("variable %q not found", name)
	return ""
}

func TestExpectedObjectsShape(t *testing.T) {
	want := mustExpected(t, opconfig.Default())
	if len(want) != len(PolicyNames) {
		t.Fatalf("got %d objects, want %d", len(want), len(PolicyNames))
	}
	for i, e := range want {
		if e.Policy.Name != PolicyNames[i] || e.Binding.Name != PolicyNames[i] || e.Binding.Spec.PolicyName != PolicyNames[i] {
			t.Errorf("object %d names: %s %s %s", i, e.Policy.Name, e.Binding.Name, e.Binding.Spec.PolicyName)
		}
		if *e.Policy.Spec.FailurePolicy != admissionregistrationv1.Fail || e.Policy.Spec.ParamKind != nil {
			t.Errorf("%s: failurePolicy or paramKind wrong", e.Policy.Name)
		}
		if !slices.Equal(e.Binding.Spec.ValidationActions, []admissionregistrationv1.ValidationAction{admissionregistrationv1.Deny}) {
			t.Errorf("%s: validationActions = %v", e.Policy.Name, e.Binding.Spec.ValidationActions)
		}
		if e.Binding.Spec.MatchResources != nil || e.Binding.Spec.ParamRef != nil {
			t.Errorf("%s: binding must not narrow or take params", e.Policy.Name)
		}
	}
}

func TestExpectedObjectsUseTheConfiguration(t *testing.T) {
	cfg := opconfig.Default()
	cfg.Kinds.CiliumClusterwide = true
	cfg.Cilium.Namespace = "cilium"
	cfg.AdmissionPolicy.BreakGlassGroups = []string{`odd"group`}
	cfg.AdmissionPolicy.GitOpsAppliers = []string{"system:serviceaccount:shop:flux"}
	want := mustExpected(t, cfg)
	authz, guard := want[0].Policy.Spec, want[1].Policy.Spec

	checks := map[string]string{
		variable(t, authz, "operatorUser"):        `"system:serviceaccount:nomothetes-system:nomothetes-operator"`,
		variable(t, authz, "gitopsAppliers"):      `["system:serviceaccount:shop:flux"]`,
		variable(t, guard, "breakGlassGroups"):    `["odd\"group"]`,
		variable(t, guard, "protectedNamespaces"): `["cilium","kube-system","nomothetes-system"]`,
		variable(t, guard, "enabledResources"):    `["cilium.io/ciliumnetworkpolicies","cilium.io/ciliumclusterwidenetworkpolicies"]`,
		variable(t, guard, "systemDeleters"):      `["system:serviceaccount:kube-system:generic-garbage-collector","system:serviceaccount:kube-system:namespace-controller"]`,
	}
	for got, want := range checks {
		if got != want {
			t.Errorf("expression = %s, want %s", got, want)
		}
	}
}

func TestExpectedObjectsRejectsAnInvalidConfig(t *testing.T) {
	cfg := opconfig.Default()
	cfg.AdmissionPolicy.Enabled = false // Required stays true
	if _, err := ExpectedObjects(cfg); err == nil {
		t.Fatal("an invalid configuration must be an error")
	}
	if _, err := ExpectedObjects(nil); err == nil {
		t.Fatal("a nil configuration must be an error")
	}
}

func TestChildrenGuardMatchesEveryKindButNoSubresource(t *testing.T) {
	guard := mustExpected(t, opconfig.Default())[1].Policy.Spec
	var got []string
	for _, r := range guard.MatchConstraints.ResourceRules {
		for _, res := range r.Resources {
			if strings.Contains(res, "/") {
				t.Errorf("rule matches subresource %q; controllers must keep writing status", res)
			}
			got = append(got, r.APIGroups[0]+"/"+res)
		}
	}
	for _, k := range kinds.All {
		if !slices.Contains(got, k.Group+"/"+k.Resource) {
			t.Errorf("children-guard does not match %s/%s", k.Group, k.Resource)
		}
	}
}

// Once the owner named by an ownerReference on an MP or CMP is gone, the
// garbage collector deletes the policy and so its children, as a system
// deleter. The authorizer must see ownerReference changes and refuse new ones.
// The T6 envtest suite proves the behaviour against an API server.
func TestAuthorizerRefusesOwnerReferencesOnPolicies(t *testing.T) {
	authz := mustExpected(t, opconfig.Default())[0].Policy.Spec
	if len(authz.MatchConditions) != 1 || !strings.Contains(authz.MatchConditions[0].Expression,
		"object.metadata.?ownerReferences.orValue([]) != oldObject.metadata.?ownerReferences.orValue([])") {
		t.Error("matchCondition relevant-change skips UPDATEs that change only ownerReferences")
	}
	if expr := variable(t, authz, "addsOwnerRef"); !strings.Contains(expr, "variables.isCreate") || !strings.Contains(expr, "o.uid == r.uid") {
		t.Errorf("addsOwnerRef = %s", expr)
	}
	if !slices.ContainsFunc(authz.Validations, func(v admissionregistrationv1.Validation) bool {
		return v.Expression == "!variables.addsOwnerRef"
	}) {
		t.Error("no validation refuses a new ownerReference on a policy")
	}
}

func allExpressions(spec admissionregistrationv1.ValidatingAdmissionPolicySpec) map[string]string {
	out := map[string]string{}
	for _, c := range spec.MatchConditions {
		out["matchCondition "+c.Name] = c.Expression
	}
	for _, v := range spec.Variables {
		out["variable "+v.Name] = v.Expression
	}
	for i, v := range spec.Validations {
		out["validation "+v.Message+string(rune('0'+i))] = v.Expression
	}
	return out
}

// Each authorizer check costs 350000 against a per-expression limit of
// 1000000. Variables are charged on their own, so one check per variable and
// none in validations keeps every expression under the limit.
func TestAtMostOneAuthorizerCheckPerExpression(t *testing.T) {
	for _, e := range mustExpected(t, opconfig.Default()) {
		for where, expr := range allExpressions(e.Policy.Spec) {
			n := strings.Count(expr, ".check(")
			if strings.HasPrefix(where, "validation") && n > 0 {
				t.Errorf("%s %s calls the authorizer; use a variable", e.Policy.Name, where)
			}
			// A ternary may name two checks but evaluates one.
			if n > 2 || (n == 2 && !strings.Contains(expr, " ? ")) {
				t.Errorf("%s %s has %d authorizer checks", e.Policy.Name, where, n)
			}
		}
	}
}

// Empty request fields are absent keys, not empty strings (verified on
// 1.30.3 and 1.33.0), and DeleteCollection and generateName requests have no
// request.name. Every such access must use optional syntax.
func TestRequestFieldsUseOptionalAccess(t *testing.T) {
	bare := regexp.MustCompile(`request\.(subResource|namespace|dryRun|options|name)\b|request\.userInfo\.groups|request\.resource\.group`)
	for _, e := range mustExpected(t, opconfig.Default()) {
		for where, expr := range allExpressions(e.Policy.Spec) {
			if m := bare.FindString(expr); m != "" {
				t.Errorf("%s %s reads %q without optional access", e.Policy.Name, where, m)
			}
		}
	}
}
