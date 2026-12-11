package admission

import (
	"context"
	"errors"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// ErrNotImplemented is returned by the stubs until M0.04 lands.
var ErrNotImplemented = errors.New("admission: not implemented (work package M0.04)")

// NewGuard is a stub until M0.04-T5.
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	return GuardFunc(func(context.Context) (GuardResult, error) { return GuardResult{}, ErrNotImplemented })
}

// CheckProtected is a stub until M0.04-T4.
func CheckProtected(p v1alpha1.PolicyObject, rendered *render.Result, cfg *opconfig.Config) ProtectedDecision {
	return ProtectedDecision{Protected: true, Allowed: false, Message: ErrNotImplemented.Error()}
}
