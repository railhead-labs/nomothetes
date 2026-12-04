package v1alpha1

import "regexp"

// Labels set on every child object the operator renders, and on objects a human
// marks for adoption.
const (
	// LabelManagedBy marks every child. The children-guard VAP denies everyone
	// except the operator from adding, removing or keeping it on a write.
	LabelManagedBy = "app.kubernetes.io/managed-by"
	// LabelManagedByValue is the only value Nomothetes writes for LabelManagedBy.
	LabelManagedByValue = "nomothetes"
	// LabelOwner names the owning ManagedPolicy or ClusterManagedPolicy.
	// Its value is OwnerValue(namespace, name).
	LabelOwner = "policy.nomothetes.io/owner"
	// LabelAdoptable is set by a human, with their own credential, on an existing
	// object the operator may adopt. Its value is OwnerValue of the adopting MP or CMP.
	LabelAdoptable = "policy.nomothetes.io/adoptable"
	// LabelProtected is set by the operator on children in a protected namespace,
	// mirrored from the owner's checked AnnotationAllowProtected.
	LabelProtected = "policy.nomothetes.io/protected"
)

// Annotations on ManagedPolicy and ClusterManagedPolicy objects, and on the CRDs.
const (
	// AnnotationAppliedBy is written by `nomo apply`: its SelfSubjectReview
	// username. The authorizer VAP requires it to equal request.userInfo.username,
	// except for gitopsAppliers.
	AnnotationAppliedBy = "policy.nomothetes.io/applied-by"
	// AnnotationConsents holds plan consents bound to the content they approve
	// (design §16.3 items 3 and 4): comma-separated entries
	// "<consent>@sha256:<64 hex>", where the hash is render.DesiredSpecHash of
	// the spec that consent approves, spec.resource and spec.candidate
	// together (findings.FormatConsentAnnotation). Only `nomo verify` takes
	// consents from it, and it honours an entry only while its hash equals
	// render.DesiredSpecHash of the changed spec. `nomo plan` and `nomo apply`
	// take consents only from --accept, which the human types; apply writes
	// this annotation as a record, the plan's consents bound to the spec it
	// writes, and replaces any existing value. In a GitOps repository a human
	// adds it from the line PR.md prints. `nomo gitops write` and Claude never
	// write it.
	AnnotationConsents = "policy.nomothetes.io/consents"
	// AnnotationPlanHash is written by `nomo apply`: the 64-character lowercase hex
	// sha256 of the plan file bytes.
	AnnotationPlanHash = "policy.nomothetes.io/plan-hash"
	// AnnotationAdopt is written by `nomo wrap --from-cluster`. Its value is the
	// JSON form of AdoptRef.
	AnnotationAdopt = "policy.nomothetes.io/adopt"
	// AnnotationAccepted is a gate bypass written by a human. Its value is free text,
	// the reason, at most MaxAcceptedLength bytes. `verify` honours it only with an
	// approving review from gates.bypassApprovers.
	AnnotationAccepted = "policy.nomothetes.io/accepted"
	// AnnotationPromotion is written by `nomo promote` (M2). Its value is the JSON
	// form of PromotionRecord.
	AnnotationPromotion = "policy.nomothetes.io/promotion"
	// AnnotationAllowProtected lets an MP or CMP target a protected namespace. The
	// value must be "true". Setting it needs `use` on the virtual resource
	// protectednamespaces (authorizer VAP).
	AnnotationAllowProtected = "policy.nomothetes.io/allow-protected"
	// AnnotationAllowDelete on a Nomothetes CRD lets the crd-guard VAP admit its
	// deletion. The value must be "true".
	AnnotationAllowDelete = "policy.nomothetes.io/allow-delete"
)

// MaxAcceptedLength caps the AnnotationAccepted value.
const MaxAcceptedLength = 1024

// Fixed names and identities.
const (
	// DefaultNamespace is where the chart installs the operator.
	DefaultNamespace = "nomothetes-system"
	// OperatorServiceAccount is the operator's ServiceAccount name.
	OperatorServiceAccount = "nomothetes-operator"
	// OperatorUsername is the operator ServiceAccount's username, as VAPs see it.
	OperatorUsername = "system:serviceaccount:" + DefaultNamespace + ":" + OperatorServiceAccount
	// FieldManagerOperator is the field manager for every operator write,
	// including the status subresource. Gates check it.
	FieldManagerOperator = "nomothetes-operator"
	// FieldManagerCLI is the field manager for `nomo apply`.
	FieldManagerCLI = "nomothetes-cli"
	// LeaderElectionID is the operator's leader Lease name in DefaultNamespace.
	LeaderElectionID = "nomothetes-operator-leader"
	// QueryServiceName and QueryServicePortName address the query API (M1)
	// through services/proxy as "nomothetes:http".
	QueryServiceName     = "nomothetes"
	QueryServicePortName = "http"
	// ProtectedNamespacesResource is the virtual resource in GroupVersion.Group
	// whose `use` verb grants the protected-namespace override.
	ProtectedNamespacesResource = "protectednamespaces"
	// VisibilityPolicyName is the reserved MP name `nomo observe enable` plans (M1).
	VisibilityPolicyName = "nmt-visibility"
)

// MaxOwnerValueLength is the Kubernetes label-value limit.
const MaxOwnerValueLength = 63

var ownerValueRE = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?\.)?[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// OwnerValue is the LabelOwner and LabelAdoptable value for an owner:
// "<namespace>.<name>" for a ManagedPolicy and "<name>" for a
// ClusterManagedPolicy (namespace ""). MP and CMP names are DNS-1123 labels
// (CRD CEL), so the dot separates the two parts without ambiguity.
func OwnerValue(namespace, name string) string {
	if namespace == "" {
		return name
	}
	return namespace + "." + name
}

// OwnerValueFits reports whether OwnerValue(namespace, name) fits in a label value.
// The renderer returns InvalidSpec when it does not.
func OwnerValueFits(namespace, name string) bool {
	return len(OwnerValue(namespace, name)) <= MaxOwnerValueLength
}

// ParseOwnerValue splits a LabelOwner or LabelAdoptable value. A value without a
// dot names a ClusterManagedPolicy and returns namespace "".
func ParseOwnerValue(v string) (namespace, name string, ok bool) {
	if len(v) > MaxOwnerValueLength || !ownerValueRE.MatchString(v) {
		return "", "", false
	}
	for i := 0; i < len(v); i++ {
		if v[i] == '.' {
			return v[:i], v[i+1:], true
		}
	}
	return "", v, true
}
