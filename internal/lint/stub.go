package lint

import (
	"context"
	"errors"
)

// ErrNotImplemented is returned by the stubs until M0.05 lands.
var ErrNotImplemented = errors.New("lint: not implemented (work package M0.05)")

// Changed lints every MP or CMP document changed between Base and the working
// tree, labels each change with classify, and reports CLS-*, REV-001,
// BYPASS-001, CFG-001 and LAYOUT-001 findings. It runs git in RepoRoot.
func Changed(ctx context.Context, opts ChangedOptions) (*ChangedResult, error) {
	return nil, ErrNotImplemented
}
