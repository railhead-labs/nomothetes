package render

import (
	"errors"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// ErrNotImplemented is returned by the stubs until M0.02 lands.
var ErrNotImplemented = errors.New("render: not implemented (work package M0.02)")

// Render renders spec for owner. It returns *InvalidSpecError for every refusal
// listed in design §3 ("Rendering rejects with InvalidSpec") and for:
//   - an embedded metadata.namespace that is set and differs from owner.Namespace
//     (a CMP's embedded objects must have none);
//   - an owner whose OwnerValue does not fit in a label value (63 characters).
//
// Every child gets the labels v1alpha1.LabelManagedBy=LabelManagedByValue and
// v1alpha1.LabelOwner=owner.LabelValue(), owner.OwnerReference() when non-nil,
// and namespace owner.Namespace. From embedded metadata only the name and the
// labels are copied, minus LabelManagedBy and any label whose key prefix is
// nomothetes.io or ends in ".nomothetes.io". Embedded finalizers or
// ownerReferences are InvalidSpec. The primary keeps the base name; the candidate is named
// CandidateName(base, RenderedHash). The base name is the embedded
// metadata.name, or owner.Name when it is empty.
func Render(owner Owner, spec *v1alpha1.ManagedPolicySpec, opts Options) (*Result, error) {
	return nil, ErrNotImplemented
}

// Probe returns the throw-away probe for a rendered Cilium primary: named
// ProbeName(base), same rules, every endpointSelector and nodeSelector
// replaced by an unsatisfiable selector (In [x] plus DoesNotExist on one key).
func Probe(primary *Child) (*Child, error) {
	return nil, ErrNotImplemented
}

// DiffPaths returns the sorted dotted paths under want that are absent from or
// unequal in live (subset semantics). It is the port of diffPaths from the old
// operator (design §13): server-owned metadata and status are ignored, maps
// recurse, slices compare whole with EqualValues.
func DiffPaths(want, live map[string]any) []string {
	return nil
}

// EqualValues compares decoded JSON or YAML values structurally, treating
// int, int32, int64, float32 and float64 holding the same number as equal.
func EqualValues(want, live any) bool {
	return false
}
