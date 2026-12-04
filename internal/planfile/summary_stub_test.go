package planfile

import (
	"errors"
	"testing"
)

// M0.07 deletes this file together with summary_stub.go.
func TestSummaryStub(t *testing.T) {
	if _, err := Summary(samplePlan(), "dev-us"); !errors.Is(err, ErrSummaryNotImplemented) {
		t.Fatalf("Summary stub = %v", err)
	}
}
