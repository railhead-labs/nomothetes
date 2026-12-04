package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// DriftMode says what the operator does when a child differs from its rendered form.
// +kubebuilder:validation:Enum=Correct;Report
type DriftMode string

const (
	// DriftCorrect rewrites a drifted child (the default).
	DriftCorrect DriftMode = "Correct"
	// DriftReport sets the Drifted condition and emits an Event instead.
	DriftReport DriftMode = "Report"
)

// ManagedPolicySpec is shared by ManagedPolicy and ClusterManagedPolicy.
//
// | spec holds             | meaning                         |
// |------------------------|---------------------------------|
// | candidate only         | a new policy under evaluation   |
// | resource and candidate | an update under evaluation      |
// | resource only          | enforcing                       |
type ManagedPolicySpec struct {
	// Resource is the enforced policy object, written in full
	// (apiVersion, kind, metadata, spec). The operator renders the primary child from it.
	// +optional
	// +kubebuilder:validation:EmbeddedResource
	Resource *runtime.RawExtension `json:"resource,omitempty"`

	// Candidate is the policy object under evaluation, written in full. The
	// operator renders a separate candidate child from it.
	// +optional
	// +kubebuilder:validation:EmbeddedResource
	Candidate *runtime.RawExtension `json:"candidate,omitempty"`

	// Drift is Correct (default) or Report.
	// +optional
	// +kubebuilder:default=Correct
	Drift DriftMode `json:"drift,omitempty"`

	// Suspend stops the operator from writing children. Existing children stay.
	// +optional
	Suspend bool `json:"suspend,omitempty"`
}

// ChildRole is the role of a rendered child.
// +kubebuilder:validation:Enum=Primary;Candidate;Probe
type ChildRole string

const (
	// RolePrimary is the child rendered from spec.resource. It keeps the embedded name.
	RolePrimary ChildRole = "Primary"
	// RoleCandidate is the child rendered from spec.candidate, named <name>-nmt-c<h6>.
	RoleCandidate ChildRole = "Candidate"
	// RoleProbe is the throw-away Cilium object <name>-nmt-probe that validates an update.
	RoleProbe ChildRole = "Probe"
)

// ChildVerdict is the controller's verdict on one child.
// +kubebuilder:validation:Enum=Valid;Invalid;NotValidated;Pending
type ChildVerdict string

const (
	VerdictValid        ChildVerdict = "Valid"
	VerdictInvalid      ChildVerdict = "Invalid"
	VerdictNotValidated ChildVerdict = "NotValidated"
	VerdictPending      ChildVerdict = "Pending"
)

// ChildStatus records one child the operator owns.
type ChildStatus struct {
	Role       ChildRole `json:"role"`
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	// +optional
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// +optional
	UID string `json:"uid,omitempty"`
	// RenderedHash is render.ContentHash of the rendered child ("sha256:<hex>").
	// +optional
	RenderedHash string `json:"renderedHash,omitempty"`
	// ValidatedHash is the last RenderedHash the controller validated.
	// +optional
	ValidatedHash string `json:"validatedHash,omitempty"`
	// +optional
	AppliedAt *metav1.Time `json:"appliedAt,omitempty"`
	// +optional
	Verdict ChildVerdict `json:"verdict,omitempty"`
}

// EvidenceSummary is the operator's measured-evidence summary for the current
// candidate. Defined in M0, written from M2.
type EvidenceSummary struct {
	// +optional
	CandidateHash string `json:"candidateHash,omitempty"`
	// +optional
	Since *metav1.Time `json:"since,omitempty"`
	// WouldDrop counts would-drop connections since Since.
	// +optional
	WouldDrop int64 `json:"wouldDrop,omitempty"`
	// IncompleteH counts incomplete hours in the window.
	// +optional
	IncompleteH int32 `json:"incompleteH,omitempty"`
	// TransitionShareMilli is the share of transition-tagged flows, in thousandths (0-1000).
	// +optional
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=1000
	TransitionShareMilli int32 `json:"transitionShareMilli,omitempty"`
	// Inconclusive lists the INCONCLUSIVE parts by code.
	// +optional
	// +listType=set
	Inconclusive []string `json:"inconclusive,omitempty"`
	// EnforcementOff counts selected endpoints in endpoint audit mode.
	// +optional
	EnforcementOff int32 `json:"enforcementOff,omitempty"`
	// StoreHead is the store hash-chain head when the summary was computed.
	// +optional
	StoreHead string `json:"storeHead,omitempty"`
}

// AppliedBy is copied from the VAP-checked annotations of the last apply.
type AppliedBy struct {
	// +optional
	User string `json:"user,omitempty"`
	// Consents are the consents of the consents annotation that are bound to
	// this generation's spec (findings.ConsentsFor with render.DesiredSpecHash).
	// Entries bound to an earlier spec are left out.
	// +optional
	// +listType=set
	Consents []string `json:"consents,omitempty"`
	// +optional
	PlanHash string `json:"planHash,omitempty"`
}

// Failure is the last failure. It survives later successes.
type Failure struct {
	Generation int64       `json:"generation"`
	Time       metav1.Time `json:"time"`
	Reason     string      `json:"reason"`
	// Message is sanitised by internal/sanitize before it is written.
	// +optional
	Message string `json:"message,omitempty"`
}

// DriftStatus describes the latest drift.
type DriftStatus struct {
	// +optional
	DetectedAt *metav1.Time `json:"detectedAt,omitempty"`
	// Paths are the dotted paths that differ (render.DiffPaths).
	// +optional
	// +listType=atomic
	Paths []string `json:"paths,omitempty"`
	// FieldManagers are managedFields manager names. They are client-chosen hints, not identities.
	// +optional
	// +listType=atomic
	FieldManagers []string `json:"fieldManagers,omitempty"`
	// Corrections1h counts corrections in the last hour.
	// +optional
	Corrections1h int32 `json:"corrections1h,omitempty"`
}

// ManagedPolicyStatus is written only by the operator ServiceAccount (VAP).
type ManagedPolicyStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	// +optional
	// +listType=atomic
	Children []ChildStatus `json:"children,omitempty"`
	// CandidateSince is the current candidate child's server-set creationTimestamp.
	// +optional
	CandidateSince *metav1.Time `json:"candidateSince,omitempty"`
	// +optional
	Evidence *EvidenceSummary `json:"evidence,omitempty"`
	// +optional
	AppliedBy *AppliedBy `json:"appliedBy,omitempty"`
	// +optional
	LastFailure *Failure `json:"lastFailure,omitempty"`
	// +optional
	Drift *DriftStatus `json:"drift,omitempty"`
}

// ManagedPolicy holds namespaced policy children. In M0 it serves only
// cilium.io/v2 CiliumNetworkPolicy. Children are forced into its namespace.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=mp,categories=nomothetes
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && !self.metadata.name.contains('.') && !self.metadata.name.contains('-nmt-')",message="metadata.name must be a DNS-1123 label of at most 63 characters and must not contain '-nmt-'"
// +kubebuilder:validation:XValidation:rule="has(self.spec.resource) || has(self.spec.candidate)",message="spec.resource or spec.candidate must be set"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.resource) || !has(self.spec.candidate) || (self.spec.resource.apiVersion == self.spec.candidate.apiVersion && self.spec.resource.kind == self.spec.candidate.kind)",message="spec.resource and spec.candidate must have the same apiVersion and kind"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || !has(self.spec.resource.metadata) || !has(self.spec.resource.metadata.name) || self.spec.resource.metadata.name == self.metadata.name) && (!has(self.spec.candidate) || !has(self.spec.candidate.metadata) || !has(self.spec.candidate.metadata.name) || self.spec.candidate.metadata.name == self.metadata.name)",message="embedded metadata.name must be empty or equal metadata.name"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || !has(self.spec.resource.metadata) || !has(self.spec.resource.metadata.generateName)) && (!has(self.spec.candidate) || !has(self.spec.candidate.metadata) || !has(self.spec.candidate.metadata.generateName))",message="embedded metadata.generateName is not allowed"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || !(self.spec.resource.kind in ['CiliumClusterwideNetworkPolicy', 'TracingPolicy'])) && (!has(self.spec.candidate) || !(self.spec.candidate.kind in ['CiliumClusterwideNetworkPolicy', 'TracingPolicy']))",message="cluster-scoped kinds (CiliumClusterwideNetworkPolicy, TracingPolicy) belong in a ClusterManagedPolicy"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || !(self.spec.resource.kind in ['HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute'])) && (!has(self.spec.candidate) || !(self.spec.candidate.kind in ['HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute']))",message="Gateway routes are not served until milestone M3"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || self.spec.resource.kind != 'TracingPolicyNamespaced') && (!has(self.spec.candidate) || self.spec.candidate.kind != 'TracingPolicyNamespaced')",message="Tetragon kinds are not served until milestone M4"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || self.spec.resource.kind in ['CiliumClusterwideNetworkPolicy', 'TracingPolicy', 'TracingPolicyNamespaced', 'HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute'] || (self.spec.resource.apiVersion == 'cilium.io/v2' && self.spec.resource.kind == 'CiliumNetworkPolicy')) && (!has(self.spec.candidate) || self.spec.candidate.kind in ['CiliumClusterwideNetworkPolicy', 'TracingPolicy', 'TracingPolicyNamespaced', 'HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute'] || (self.spec.candidate.apiVersion == 'cilium.io/v2' && self.spec.candidate.kind == 'CiliumNetworkPolicy'))",message="ManagedPolicy accepts only apiVersion cilium.io/v2, kind CiliumNetworkPolicy in this release"
type ManagedPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ManagedPolicySpec `json:"spec"`
	// +optional
	Status ManagedPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ManagedPolicyList is a list of ManagedPolicy.
type ManagedPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ManagedPolicy `json:"items"`
}

// ClusterManagedPolicy holds cluster-scoped policy children. In M0 it serves
// only cilium.io/v2 CiliumClusterwideNetworkPolicy.
//
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=cmp,categories=nomothetes
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="size(self.metadata.name) <= 63 && !self.metadata.name.contains('.') && !self.metadata.name.contains('-nmt-')",message="metadata.name must be a DNS-1123 label of at most 63 characters and must not contain '-nmt-'"
// +kubebuilder:validation:XValidation:rule="has(self.spec.resource) || has(self.spec.candidate)",message="spec.resource or spec.candidate must be set"
// +kubebuilder:validation:XValidation:rule="!has(self.spec.resource) || !has(self.spec.candidate) || (self.spec.resource.apiVersion == self.spec.candidate.apiVersion && self.spec.resource.kind == self.spec.candidate.kind)",message="spec.resource and spec.candidate must have the same apiVersion and kind"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || !has(self.spec.resource.metadata) || !has(self.spec.resource.metadata.name) || self.spec.resource.metadata.name == self.metadata.name) && (!has(self.spec.candidate) || !has(self.spec.candidate.metadata) || !has(self.spec.candidate.metadata.name) || self.spec.candidate.metadata.name == self.metadata.name)",message="embedded metadata.name must be empty or equal metadata.name"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || !has(self.spec.resource.metadata) || !has(self.spec.resource.metadata.generateName)) && (!has(self.spec.candidate) || !has(self.spec.candidate.metadata) || !has(self.spec.candidate.metadata.generateName))",message="embedded metadata.generateName is not allowed"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || !(self.spec.resource.kind in ['CiliumNetworkPolicy', 'TracingPolicyNamespaced', 'HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute'])) && (!has(self.spec.candidate) || !(self.spec.candidate.kind in ['CiliumNetworkPolicy', 'TracingPolicyNamespaced', 'HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute']))",message="namespaced kinds (CiliumNetworkPolicy, TracingPolicyNamespaced, Gateway routes) belong in a ManagedPolicy"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || self.spec.resource.kind != 'TracingPolicy') && (!has(self.spec.candidate) || self.spec.candidate.kind != 'TracingPolicy')",message="Tetragon kinds are not served until milestone M4"
// +kubebuilder:validation:XValidation:rule="(!has(self.spec.resource) || self.spec.resource.kind in ['CiliumNetworkPolicy', 'TracingPolicy', 'TracingPolicyNamespaced', 'HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute'] || (self.spec.resource.apiVersion == 'cilium.io/v2' && self.spec.resource.kind == 'CiliumClusterwideNetworkPolicy')) && (!has(self.spec.candidate) || self.spec.candidate.kind in ['CiliumNetworkPolicy', 'TracingPolicy', 'TracingPolicyNamespaced', 'HTTPRoute', 'GRPCRoute', 'TCPRoute', 'TLSRoute'] || (self.spec.candidate.apiVersion == 'cilium.io/v2' && self.spec.candidate.kind == 'CiliumClusterwideNetworkPolicy'))",message="ClusterManagedPolicy accepts only apiVersion cilium.io/v2, kind CiliumClusterwideNetworkPolicy in this release"
type ClusterManagedPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec ManagedPolicySpec `json:"spec"`
	// +optional
	Status ManagedPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ClusterManagedPolicyList is a list of ClusterManagedPolicy.
type ClusterManagedPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ClusterManagedPolicy `json:"items"`
}
