// Package admission holds the three ValidatingAdmissionPolicies the chart
// installs (design §3 "VAPs"), the operator's guard that compares the live
// VAPs and bindings with what it compiled in, and the protected-namespace check.
//
// Ownership: M0.01 owns types.go. M0.04 implements stub.go, deletes it and
// stub_test.go, and must keep every signature. M0.03 calls Guard and
// CheckProtected from the reconciler.
package admission

import (
	"context"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// VAP names. Each binding has the same name as its policy.
const (
	PolicyAuthorizer    = "nomothetes-authorizer"
	PolicyChildrenGuard = "nomothetes-children-guard"
	PolicyCRDGuard      = "nomothetes-crd-guard"
)

// PolicyNames lists the three VAPs in a fixed order.
var PolicyNames = []string{PolicyAuthorizer, PolicyChildrenGuard, PolicyCRDGuard}

// Expected is one VAP and its binding as the operator compiles them in.
type Expected struct {
	Policy  *admissionregistrationv1.ValidatingAdmissionPolicy
	Binding *admissionregistrationv1.ValidatingAdmissionPolicyBinding
}

// Mismatch is one difference between an expected and a live object.
type Mismatch struct {
	Policy string // one of PolicyNames
	Field  string // for example "binding.validationActions" or "policy.celHash"
	Detail string // fixed text, for example "missing" or "Deny not present"
}

// String formats the mismatch for nomothetes-info and conditions.
func (m Mismatch) String() string {
	if m.Detail == "" {
		return m.Policy + ": " + m.Field
	}
	return m.Policy + ": " + m.Field + ": " + m.Detail
}

// GuardResult is the outcome of one guard check.
type GuardResult struct {
	// State is GuardGuarded, GuardMissing, or GuardUnguarded when
	// admissionPolicy.required is false (then nothing is compared).
	State      nomoinfo.GuardState
	Mismatches []Mismatch
}

// Blocked reports whether the operator must not write (Ready=False GuardMissing).
// It fails closed: only GuardGuarded and GuardUnguarded allow writes, so the
// zero value and any unknown state block (design §16.3 item 8).
func (r GuardResult) Blocked() bool {
	return r.State != nomoinfo.GuardGuarded && r.State != nomoinfo.GuardUnguarded
}

// Guard checks the live VAPs and bindings. The reconciler calls it before
// every write.
type Guard interface {
	Check(ctx context.Context) (GuardResult, error)
}

// GuardFunc adapts a function to Guard. Tests use it.
type GuardFunc func(ctx context.Context) (GuardResult, error)

// Check calls f.
func (f GuardFunc) Check(ctx context.Context) (GuardResult, error) { return f(ctx) }

// ProtectedDecision is the outcome of CheckProtected.
type ProtectedDecision struct {
	// Protected is true when the policy targets, or may target, a protected namespace.
	Protected bool
	// Allowed is true when it is not protected, or carries allow-protected: "true".
	Allowed bool
	// Message is fixed text for the ProtectedNamespace condition.
	Message string
}
