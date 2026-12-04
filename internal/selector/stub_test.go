package selector

import (
	"errors"
	"testing"
)

// M0.06 deletes this file together with stub.go.
func TestStubsReturnNotImplemented(t *testing.T) {
	if _, err := Analyze(AnalyzeInput{}); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Analyze stub = %v", err)
	}
	if _, err := Evaluate(Policies{}, Config{}, nil); !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("Evaluate stub = %v", err)
	}
}
