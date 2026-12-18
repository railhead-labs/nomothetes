// Package selector evaluates Cilium selectors against CiliumEndpoint identity
// labels and computes default-deny per endpoint and direction, before and
// after a change (design §6, `check`). Its evidence label is "estimate".
//
// Ownership: M0.01 owns types.go. M0.06 implements stub.go, deletes it and
// stub_test.go, and must keep every signature.
package selector

import (
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

// Direction of traffic relative to the selected endpoint.
type Direction string

const (
	Ingress Direction = "ingress"
	Egress  Direction = "egress"
)

// Endpoint is one CiliumEndpoint as check sees it.
type Endpoint struct {
	Namespace string
	Name      string // CiliumEndpoint name
	Identity  int64  // status.identity.id
	// Labels are status.identity.labels: "source:key=value", or "source:key"
	// when the value is empty; sorted.
	Labels []string
}

// Config is the Cilium configuration that selector evaluation depends on.
type Config struct {
	ClusterName               string // cluster-name
	PolicyDefaultLocalCluster bool   // policy-default-local-cluster
	NonDefaultDenyPolicies    bool   // enable-non-default-deny-policies
	EnablePolicy              string // enable-policy: "default", "always" or "never"
	K8sNetworkPolicy          bool   // enable-k8s-networkpolicy
	K8sClusterNetworkPolicy   bool   // enable-k8s-cluster-network-policy (1.20+)
}

// Policies is a set of policies that decides default-deny.
type Policies struct {
	Cilium          []*unstructured.Unstructured // CNP and CCNP objects
	NetworkPolicies []*unstructured.Unstructured // networking.k8s.io/v1 NetworkPolicy objects
}

// EndpointState is default-deny per direction for one endpoint.
type EndpointState struct {
	Endpoint           Endpoint
	IngressDefaultDeny bool
	EgressDefaultDeny  bool
}

// Flip is an endpoint-direction whose default-deny changes.
type Flip struct {
	Endpoint  Endpoint
	Direction Direction
	Before    bool
	After     bool
}

// Widening is an endpoint-direction, already default-deny, where a candidate's
// allows take effect at once (consent `widening`, CNP-011).
type Widening struct {
	Endpoint  Endpoint
	Direction Direction
	Candidate string // candidate child name
}

// L7Bypass is an endpoint-port where a candidate's L4-only or DNS-* rule
// switches off an enforcing policy's L7 rules (consent `l7-bypass`, CNP-009).
type L7Bypass struct {
	Endpoint  Endpoint
	Direction Direction
	Port      int32
	Protocol  string // "TCP", "UDP" or "ANY"
	Candidate string
}

// RequirementResult is one selector requirement and whether an endpoint met it.
type RequirementResult struct {
	Requirement string // Cilium form, for example "k8s:app In [api]"
	Met         bool
}

// Explanation is the result of Explain (`check --explain-selector`).
type Explanation struct {
	Matched      bool
	Requirements []RequirementResult
}

// AnalyzeInput is everything Analyze needs. The CLI gathers it (M0.06).
type AnalyzeInput struct {
	Config    Config
	Endpoints []Endpoint
	// Live is every CNP, CCNP and NetworkPolicy in the cluster now, including
	// the live children of the policies under check.
	Live Policies
	// Replace are live children the change replaces or deletes, matched by
	// kind, namespace and name.
	Replace []*unstructured.Unstructured
	// Add are the rendered children of the change. Primaries count toward
	// default-deny; candidates count only toward Widening and L7Bypass.
	Add []*render.Child
	// TieredPoliciesPresent is true when any ClusterNetworkPolicy or
	// AdminNetworkPolicy object exists (EVAL-001).
	TieredPoliciesPresent bool
	// ProtectedNamespaces come from nomothetes-info (CNP-003).
	ProtectedNamespaces []string
}

// Analysis is the result of Analyze.
type Analysis struct {
	Before   []EndpointState
	After    []EndpointState
	Flips    []Flip
	Widening []Widening
	L7Bypass []L7Bypass
	// Findings may hold CNP-001, -002, -003, -004, -005, -007, -008, -009,
	// -011, -013, -014 and EVAL-001 to EVAL-004.
	Findings []findings.Finding
}
