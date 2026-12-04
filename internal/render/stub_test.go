package render

import (
	"errors"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// M0.02 deletes this file together with stub.go.
func TestStubsReturnNotImplemented(t *testing.T) {
	if _, err := Render(Owner{}, &v1alpha1.ManagedPolicySpec{}, Options{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Render stub = %v", err)
	}
	if _, err := Probe(&Child{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Probe stub = %v", err)
	}
}
