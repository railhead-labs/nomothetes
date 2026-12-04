package classify

import (
	"errors"
	"testing"
)

// M0.05 deletes this file together with stub.go.
func TestStubReturnsNotImplemented(t *testing.T) {
	if _, err := Classify(Input{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Classify stub = %v", err)
	}
}
