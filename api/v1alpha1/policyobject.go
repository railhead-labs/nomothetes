package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// Kind names of this API.
const (
	KindManagedPolicy        = "ManagedPolicy"
	KindClusterManagedPolicy = "ClusterManagedPolicy"
)

// PolicyObject is implemented by *ManagedPolicy and *ClusterManagedPolicy, so
// one reconciler and one CLI code path handle both kinds. It satisfies
// controller-runtime's client.Object.
// +kubebuilder:object:generate=false
type PolicyObject interface {
	metav1.Object
	runtime.Object
	// PolicySpec returns a pointer to the object's spec.
	PolicySpec() *ManagedPolicySpec
	// PolicyStatus returns a pointer to the object's status.
	PolicyStatus() *ManagedPolicyStatus
	// ClusterScoped is true for ClusterManagedPolicy.
	ClusterScoped() bool
	// PolicyKind is KindManagedPolicy or KindClusterManagedPolicy.
	PolicyKind() string
}

func (p *ManagedPolicy) PolicySpec() *ManagedPolicySpec            { return &p.Spec }
func (p *ManagedPolicy) PolicyStatus() *ManagedPolicyStatus        { return &p.Status }
func (p *ManagedPolicy) ClusterScoped() bool                       { return false }
func (p *ManagedPolicy) PolicyKind() string                        { return KindManagedPolicy }
func (p *ClusterManagedPolicy) PolicySpec() *ManagedPolicySpec     { return &p.Spec }
func (p *ClusterManagedPolicy) PolicyStatus() *ManagedPolicyStatus { return &p.Status }
func (p *ClusterManagedPolicy) ClusterScoped() bool                { return true }
func (p *ClusterManagedPolicy) PolicyKind() string                 { return KindClusterManagedPolicy }

// OwnerValueOf returns the LabelOwner value for p.
func OwnerValueOf(p PolicyObject) string {
	return OwnerValue(p.GetNamespace(), p.GetName())
}

// NewPolicyObject returns an empty object of the given kind, or nil for any other kind.
func NewPolicyObject(kind string) PolicyObject {
	switch kind {
	case KindManagedPolicy:
		return &ManagedPolicy{}
	case KindClusterManagedPolicy:
		return &ClusterManagedPolicy{}
	}
	return nil
}

// ResourceObject decodes spec.resource. It returns nil, nil when it is absent.
func (s *ManagedPolicySpec) ResourceObject() (*unstructured.Unstructured, error) {
	return decodeEmbedded(s.Resource)
}

// CandidateObject decodes spec.candidate. It returns nil, nil when it is absent.
func (s *ManagedPolicySpec) CandidateObject() (*unstructured.Unstructured, error) {
	return decodeEmbedded(s.Candidate)
}

func decodeEmbedded(raw *runtime.RawExtension) (*unstructured.Unstructured, error) {
	if raw == nil || len(raw.Raw) == 0 {
		return nil, nil
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(raw.Raw); err != nil {
		return nil, err
	}
	return u, nil
}
