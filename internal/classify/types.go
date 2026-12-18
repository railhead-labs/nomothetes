// Package classify labels a change to a ManagedPolicy or ClusterManagedPolicy
// (design §6, "Change classifier"). A change gets a set of labels, and each
// label's requirement must be met on its own.
//
// Ownership: M0.01 owns types.go. M0.05 implements stub.go, deletes it and
// stub_test.go, and must keep every signature.
package classify

import (
	"slices"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// Label is one change label.
type Label string

const (
	FirstPolicy     Label = "FirstPolicy"     // no old resource
	SelectorAdds    Label = "SelectorAdds"    // the selector may pick up new endpoints
	WidenOnly       Label = "WidenOnly"       // syntactic: only non-L7 allows appended
	Narrowing       Label = "Narrowing"       // anything else, including unparseable input
	DenyOrL7        Label = "DenyOrL7"        // new or changed *Deny or toPorts[].rules
	Removal         Label = "Removal"         // resource removed
	Revert          Label = "Revert"          // resource equals an earlier resource on the base branch
	TetragonEnforce Label = "TetragonEnforce" // M4
	Route           Label = "Route"           // M3
)

// NeedsMeasuredEvidence reports whether the label requires measured evidence
// (a verified promotion record with matching contentHash).
func (l Label) NeedsMeasuredEvidence() bool {
	return l == FirstPolicy || l == SelectorAdds || l == TetragonEnforce
}

// Finding returns the finding code a label raises, if any.
func (l Label) Finding() (findings.Code, bool) {
	switch {
	case l.NeedsMeasuredEvidence():
		return findings.CLS001, true
	case l == Narrowing:
		return findings.CLS002, true
	case l == DenyOrL7:
		return findings.CLS003, true
	case l == Removal || l == Revert:
		return findings.REV001, true
	}
	return "", false
}

// Input is one change.
type Input struct {
	// Old is the base spec: from the Git base (lint --changed, verify) or the
	// live object (plan, apply). nil when the policy is new.
	Old *v1alpha1.ManagedPolicySpec
	// New is the changed spec. nil when the policy is deleted.
	New *v1alpha1.ManagedPolicySpec
	// EarlierResourceHashes are render.EmbeddedHash values of every earlier
	// spec.resource of this policy on the base branch. Revert matches them.
	EarlierResourceHashes []string
}

// Result is the label set of a change.
type Result struct {
	// Labels are sorted and unique.
	Labels []Label
	// Reasons holds fixed text explaining each label.
	Reasons map[Label]string
}

// Has reports whether r carries label l.
func (r Result) Has(l Label) bool { return slices.Contains(r.Labels, l) }
