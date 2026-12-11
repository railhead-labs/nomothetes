package admission

import (
	"context"
	"errors"
	"testing"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// M0.04-T5 deletes this file together with stub.go.
func TestStubsReturnNotImplemented(t *testing.T) {
	if _, err := NewGuard(nil, opconfig.Default()).Check(context.Background()); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Guard stub = %v", err)
	}
}
