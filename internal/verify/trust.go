package verify

import (
	"fmt"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// StatusTrusted reports whether a gate may read a live policy's status
// (design §6): every status write came from the operator's field manager, and
// status.observedGeneration and every condition's observedGeneration equal
// metadata.generation. Manager names are client-chosen, so this is a
// consistency check; the authorizer VAP, which lets only the operator
// ServiceAccount write status, is the boundary.
func StatusTrusted(p v1alpha1.PolicyObject) (bool, string) {
	wrote := false
	for _, e := range p.GetManagedFields() {
		if e.Subresource != "status" {
			continue
		}
		if e.Manager != v1alpha1.FieldManagerOperator {
			return false, fmt.Sprintf("status was written by field manager %q", e.Manager)
		}
		wrote = true
	}
	if !wrote {
		return false, "the operator has not written status"
	}
	gen := p.GetGeneration()
	st := p.PolicyStatus()
	if st.ObservedGeneration != gen {
		return false, fmt.Sprintf("status.observedGeneration %d differs from metadata.generation %d", st.ObservedGeneration, gen)
	}
	if len(st.Conditions) == 0 {
		return false, "status has no conditions"
	}
	for _, c := range st.Conditions {
		if c.ObservedGeneration != gen {
			return false, fmt.Sprintf("condition %s has observedGeneration %d, not %d", c.Type, c.ObservedGeneration, gen)
		}
	}
	return true, ""
}
