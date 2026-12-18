// Package lint checks policy files offline (design §6, `lint`): parsing,
// schema and CEL against embedded bundles, the renderer's refusals, the
// workspace layout (LAYOUT-001) and, with a Git base, change classification.
// lint is advisory; `verify` is the gate.
//
// Ownership: M0.01 owns types.go. M0.05 implements stub.go, deletes it and
// stub_test.go, and must keep every signature.
package lint

import (
	"time"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// Options configure a lint run.
type Options struct {
	// Workspace enables LAYOUT-001 checks; nil skips them.
	Workspace *workspace.Workspace
	// Ignore hides non-blocking findings; nil hides nothing.
	Ignore *findings.IgnoreFile
	// RepoRoot makes paths repository-relative for layout checks; "" uses paths as given.
	RepoRoot string
	// Now is the clock for ignore-file expiry.
	Now time.Time
	// CiliumMinor picks the schema bundle (18, 19 or 20); 0 uses the newest.
	CiliumMinor int
}

// ChangedOptions configure `lint --changed BASE` and `verify --changed BASE`.
// Changed reads nomothetes.yaml and .nomo/ignore.yaml from Base, never from
// the working tree, and ignores Options.Workspace and Options.Ignore.
type ChangedOptions struct {
	Options
	// Base is a Git revision, for example "origin/main".
	Base string
}

// Change is one changed MP or CMP document.
type Change struct {
	Path   string // repository-relative, forward slashes
	Index  int    // document index in the file
	Labels []classify.Label
	// New is the changed object; nil when it was deleted.
	New v1alpha1.PolicyObject
	// Base is the object on Base; nil when it is new.
	Base v1alpha1.PolicyObject
}

// ChangedResult is the result of Changed.
type ChangedResult struct {
	Findings []findings.Finding
	Changes  []Change
}
