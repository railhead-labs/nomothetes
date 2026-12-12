package selector

import "errors"

// ErrNotImplemented is returned by the stubs until M0.06 lands.
var ErrNotImplemented = errors.New("selector: not implemented (work package M0.06)")

// Evaluate computes default-deny per endpoint and direction for a policy set.
func Evaluate(p Policies, cfg Config, eps []Endpoint) ([]EndpointState, error) {
	return nil, ErrNotImplemented
}

// Analyze computes before and after states, flips, widening, L7 bypass and findings.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	return nil, ErrNotImplemented
}
