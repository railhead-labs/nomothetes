// Package kinds lists the eight in-scope policy kinds (design §3, brief decision 8),
// their RBAC family, scope and the milestone that serves them.
package kinds

import "k8s.io/apimachinery/pkg/runtime/schema"

// Family is an RBAC kind family. The chart has one ClusterRole per family, and
// the opconfig `kinds` values enable them.
type Family string

const (
	FamilyCiliumNamespaced    Family = "ciliumNamespaced"
	FamilyCiliumClusterwide   Family = "ciliumClusterwide"
	FamilyTetragonNamespaced  Family = "tetragonNamespaced"
	FamilyTetragonClusterwide Family = "tetragonClusterwide"
	FamilyGatewayRoutes       Family = "gatewayRoutes"
)

// Valid reports whether f is one of the five families.
func (f Family) Valid() bool {
	switch f {
	case FamilyCiliumNamespaced, FamilyCiliumClusterwide, FamilyTetragonNamespaced,
		FamilyTetragonClusterwide, FamilyGatewayRoutes:
		return true
	}
	return false
}

// Kind describes one in-scope child kind.
type Kind struct {
	Group      string
	Version    string
	Kind       string
	Resource   string // plural resource name, for RBAC and the authorizer VAP
	Namespaced bool
	Family     Family
	Milestone  string // the milestone that serves it: "M0", "M3" or "M4"
	Served     bool   // true when this release serves it
}

// APIVersion returns "group/version".
func (k Kind) APIVersion() string { return k.GVK().GroupVersion().String() }

// GVK returns the kind's GroupVersionKind.
func (k Kind) GVK() schema.GroupVersionKind {
	return schema.GroupVersionKind{Group: k.Group, Version: k.Version, Kind: k.Kind}
}

// GVR returns the kind's GroupVersionResource.
func (k Kind) GVR() schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: k.Group, Version: k.Version, Resource: k.Resource}
}

// Kinds served in M0.
var (
	CiliumNetworkPolicy            = Kind{"cilium.io", "v2", "CiliumNetworkPolicy", "ciliumnetworkpolicies", true, FamilyCiliumNamespaced, "M0", true}
	CiliumClusterwideNetworkPolicy = Kind{"cilium.io", "v2", "CiliumClusterwideNetworkPolicy", "ciliumclusterwidenetworkpolicies", false, FamilyCiliumClusterwide, "M0", true}
)

// All lists the eight in-scope kinds. Route and Tetragon versions are
// provisional; M3 and M4 confirm them.
var All = []Kind{
	CiliumNetworkPolicy,
	CiliumClusterwideNetworkPolicy,
	{"cilium.io", "v1alpha1", "TracingPolicy", "tracingpolicies", false, FamilyTetragonClusterwide, "M4", false},
	{"cilium.io", "v1alpha1", "TracingPolicyNamespaced", "tracingpoliciesnamespaced", true, FamilyTetragonNamespaced, "M4", false},
	{"gateway.networking.k8s.io", "v1", "HTTPRoute", "httproutes", true, FamilyGatewayRoutes, "M3", false},
	{"gateway.networking.k8s.io", "v1", "GRPCRoute", "grpcroutes", true, FamilyGatewayRoutes, "M3", false},
	{"gateway.networking.k8s.io", "v1alpha2", "TCPRoute", "tcproutes", true, FamilyGatewayRoutes, "M3", false},
	{"gateway.networking.k8s.io", "v1", "TLSRoute", "tlsroutes", true, FamilyGatewayRoutes, "M3", false},
}

// Lookup finds a kind by apiVersion and kind. Both must match.
func Lookup(apiVersion, kind string) (Kind, bool) {
	for _, k := range All {
		if k.Kind == kind && k.APIVersion() == apiVersion {
			return k, true
		}
	}
	return Kind{}, false
}

// ByKind finds a kind by kind name only, whatever the version.
func ByKind(kind string) (Kind, bool) {
	for _, k := range All {
		if k.Kind == kind {
			return k, true
		}
	}
	return Kind{}, false
}
