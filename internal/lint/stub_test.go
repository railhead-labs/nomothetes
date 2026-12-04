package lint

import (
	"context"
	"errors"
	"testing"
)

// M0.05 deletes this file together with stub.go.
func TestStubsReturnNotImplemented(t *testing.T) {
	if _, err := Documents(nil, Options{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Documents stub = %v", err)
	}
	if _, err := Changed(context.Background(), ChangedOptions{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Changed stub = %v", err)
	}
}
