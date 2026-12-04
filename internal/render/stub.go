package render

import "errors"

// ErrNotImplemented is returned by the stubs until M0.02 lands.
var ErrNotImplemented = errors.New("render: not implemented (work package M0.02)")

// Probe returns the throw-away probe for a rendered Cilium primary: named
// ProbeName(base), same rules, every endpointSelector and nodeSelector
// replaced by an unsatisfiable selector (In [x] plus DoesNotExist on one key).
func Probe(primary *Child) (*Child, error) {
	return nil, ErrNotImplemented
}
