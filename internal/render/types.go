// Package render turns a ManagedPolicy or ClusterManagedPolicy into child
// objects: the primary (from spec.resource), the candidate (from spec.candidate)
// and, for Cilium updates, a throw-away probe. It is a pure function shared by
// the operator and the CLI (design §3).
//
// Ownership: M0.01 owns types.go, names.go and hash.go. M0.02 implements the
// functions in stub.go, deletes stub.go and must keep every signature.
package render

import (
	"errors"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// Owner identifies the MP or CMP that owns the rendered children.
type Owner struct {
	Kind      string // v1alpha1.KindManagedPolicy or v1alpha1.KindClusterManagedPolicy
	Namespace string // "" for a ClusterManagedPolicy
	Name      string
	// UID is "" when the owner does not exist yet (a CLI preview). The
	// children then carry no ownerReference.
	UID types.UID
}

// OwnerOf returns the Owner of p.
func OwnerOf(p v1alpha1.PolicyObject) Owner {
	return Owner{Kind: p.PolicyKind(), Namespace: p.GetNamespace(), Name: p.GetName(), UID: p.GetUID()}
}

// LabelValue is the v1alpha1.LabelOwner value for o.
func (o Owner) LabelValue() string { return v1alpha1.OwnerValue(o.Namespace, o.Name) }

// OwnerReference is the controller ownerReference every child carries, or nil
// when UID is empty.
func (o Owner) OwnerReference() *metav1.OwnerReference {
	if o.UID == "" {
		return nil
	}
	return &metav1.OwnerReference{
		APIVersion:         v1alpha1.GroupVersion.String(),
		Kind:               o.Kind,
		Name:               o.Name,
		UID:                o.UID,
		Controller:         ptr.To(true),
		BlockOwnerDeletion: ptr.To(true),
	}
}

// Child is one rendered object.
type Child struct {
	Role v1alpha1.ChildRole
	// Object is complete: apiVersion, kind, metadata (name, namespace, labels,
	// ownerReferences) and spec or specs.
	Object *unstructured.Unstructured
	// RenderedHash is ContentHash(Object).
	RenderedHash string
}

// Result is the output of Render.
type Result struct {
	Owner     Owner
	Primary   *Child // nil when spec.resource is absent
	Candidate *Child // nil when spec.candidate is absent
}

// Children returns the non-nil children: primary first.
func (r *Result) Children() []*Child {
	var out []*Child
	for _, c := range []*Child{r.Primary, r.Candidate} {
		if c != nil {
			out = append(out, c)
		}
	}
	return out
}

// Options carries the cluster facts rendering depends on.
type Options struct {
	// CiliumMinor is the cluster's Cilium minor (18, 19 or 20), or 0 when
	// unknown. Unknown renders with the rules of the newest supported minor.
	CiliumMinor int
}

// InvalidSpecError is returned for every spec the renderer refuses. The
// operator maps it to Applied=False InvalidSpec; lint maps it to SPEC-003.
type InvalidSpecError struct {
	Path    string // dotted path into the MP, for example "spec.candidate.metadata.finalizers"
	Message string // fixed text
}

func (e *InvalidSpecError) Error() string { return e.Path + ": " + e.Message }

// IsInvalidSpec reports whether err is or wraps an *InvalidSpecError.
func IsInvalidSpec(err error) bool {
	var e *InvalidSpecError
	return errors.As(err, &e)
}
