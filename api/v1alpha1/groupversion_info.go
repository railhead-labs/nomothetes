// Package v1alpha1 holds the policy.nomothetes.io/v1alpha1 API: ManagedPolicy
// (namespaced) and ClusterManagedPolicy (cluster-scoped). Both share one spec
// and one status type. The package imports only the standard library and
// k8s.io/apimachinery, so anyone can import it cheaply.
//
// +kubebuilder:object:generate=true
// +groupName=policy.nomothetes.io
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// GroupVersion is the API group and version of this package.
	GroupVersion = schema.GroupVersion{Group: "policy.nomothetes.io", Version: "v1alpha1"}

	// SchemeBuilder registers the types of this package.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)

	// AddToScheme adds the types of this package to a scheme.
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(s *runtime.Scheme) error {
	s.AddKnownTypes(GroupVersion, &ManagedPolicy{}, &ManagedPolicyList{}, &ClusterManagedPolicy{}, &ClusterManagedPolicyList{})
	metav1.AddToGroupVersion(s, GroupVersion)
	return nil
}
