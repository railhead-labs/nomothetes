package controller

import (
	"context"
	"slices"
	"testing"
)

func TestContextWarningHandler(t *testing.T) {
	ctx, sink := withWarningSink(context.Background())
	h := contextWarningHandler{}
	h.HandleWarningHeaderWithContext(ctx, 299, "", "version cilium.io/v2 is deprecated")
	h.HandleWarningHeaderWithContext(ctx, 199, "", "not a 299 warning")
	h.HandleWarningHeaderWithContext(ctx, 299, "", "")
	if got := sink.Messages(); !slices.Equal(got, []string{"version cilium.io/v2 is deprecated"}) {
		t.Fatalf("Messages = %v", got)
	}
	// A request without a sink must not panic.
	h.HandleWarningHeaderWithContext(context.Background(), 299, "", "dropped")
}
