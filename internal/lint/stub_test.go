package lint

import (
	"context"
	"errors"
	"testing"
)

// M0.05-T8 deletes this file together with stub.go.
func TestChangedStubReturnsNotImplemented(t *testing.T) {
	if _, err := Changed(context.Background(), ChangedOptions{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Changed stub = %v", err)
	}
}
