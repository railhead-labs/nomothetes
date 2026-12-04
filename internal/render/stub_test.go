package render

import (
	"errors"
	"testing"
)

// M0.02 deletes this file together with stub.go.
func TestStubsReturnNotImplemented(t *testing.T) {
	if _, err := Probe(&Child{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Probe stub = %v", err)
	}
}
