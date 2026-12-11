package admission

import (
	"context"
	"errors"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// ErrNotImplemented is returned by the stubs until M0.04 lands.
var ErrNotImplemented = errors.New("admission: not implemented (work package M0.04)")

// NewGuard is a stub until M0.04-T5.
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	return GuardFunc(func(context.Context) (GuardResult, error) { return GuardResult{}, ErrNotImplemented })
}
