package selector

import "errors"

// ErrNotImplemented is returned by the stubs until M0.06 lands.
var ErrNotImplemented = errors.New("selector: not implemented (work package M0.06)")

// Analyze computes before and after states, flips, widening, L7 bypass and findings.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	return nil, ErrNotImplemented
}
