package admission

import (
	"context"
	"errors"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// ErrNotImplemented is returned by the stubs until M0.04 lands.
var ErrNotImplemented = errors.New("admission: not implemented (work package M0.04)")

// ExpectedObjects returns the three VAPs and bindings for cfg, in PolicyNames
// order. The chart's templates are generated from the same objects, so the
// two cannot drift.
func ExpectedObjects(cfg *opconfig.Config) ([]Expected, error) {
	return nil, ErrNotImplemented
}

// Compare returns every mismatch between want and the live objects. A nil
// live object is a "missing" mismatch. It compares policyName,
// validationActions (must include Deny), the full matchResources and
// matchConstraints after defaulting, failurePolicy (must be Fail) and a hash of
// every CEL expression, variable and matchCondition.
func Compare(want Expected, livePolicy *admissionregistrationv1.ValidatingAdmissionPolicy, liveBinding *admissionregistrationv1.ValidatingAdmissionPolicyBinding) []Mismatch {
	return []Mismatch{{Policy: "*", Field: "guard", Detail: ErrNotImplemented.Error()}}
}

// NewGuard returns a Guard that reads the live objects through r. With
// cfg.AdmissionPolicy.Required false it always returns GuardUnguarded.
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	return GuardFunc(func(context.Context) (GuardResult, error) { return GuardResult{}, ErrNotImplemented })
}

// CheckProtected decides ProtectedNamespace for p and its rendered children.
// An MP is protected when its namespace is in cfg.ProtectedNamespaces. A CMP
// is protected when any rendered CCNP selector can match a protected
// namespace; a selector it cannot prove safe counts as a match.
func CheckProtected(p v1alpha1.PolicyObject, rendered *render.Result, cfg *opconfig.Config) ProtectedDecision {
	return ProtectedDecision{Protected: true, Allowed: false, Message: ErrNotImplemented.Error()}
}
