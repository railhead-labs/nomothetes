package lint

import (
	"context"
	"errors"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
)

// ErrNotImplemented is returned by the stubs until M0.05 lands.
var ErrNotImplemented = errors.New("lint: not implemented (work package M0.05)")

// Documents lints parsed documents. It returns findings, already filtered
// through Options.Ignore; the error is for internal failures only.
func Documents(docs []manifest.Document, opts Options) ([]findings.Finding, error) {
	return nil, ErrNotImplemented
}

// Paths reads files and directories with manifest.ReadPaths and lints them.
func Paths(paths []string, opts Options) ([]findings.Finding, error) {
	return nil, ErrNotImplemented
}

// Changed lints every MP or CMP document changed between Base and the working
// tree, labels each change with classify, and reports CLS-*, REV-001,
// BYPASS-001, CFG-001 and LAYOUT-001 findings. It runs git in RepoRoot.
func Changed(ctx context.Context, opts ChangedOptions) (*ChangedResult, error) {
	return nil, ErrNotImplemented
}
