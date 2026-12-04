package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// Condition types on ManagedPolicy and ClusterManagedPolicy status (design §3).
const (
	ConditionReady    = "Ready"
	ConditionApplied  = "Applied"
	ConditionAccepted = "Accepted"
	ConditionDrifted  = "Drifted"
)

// Ready reasons.
const (
	ReasonReady             = "Ready"             // True: applied, accepted, no drift
	ReasonAppliedUnverified = "AppliedUnverified" // True: Accepted is Unknown NotValidated or NotVerifiable
	ReasonUnguarded         = "Unguarded"         // True: admissionPolicy.required=false
	ReasonGuardMissing      = "GuardMissing"      // False: a VAP or binding is missing or differs
	ReasonDriftFight        = "DriftFight"        // False: 5 corrections in an hour; correction stopped
	ReasonSuspended         = "Suspended"         // False: spec.suspend is true
	ReasonNotApplied        = "NotApplied"        // False: Applied is False; see Applied's reason
	ReasonNotAccepted       = "NotAccepted"       // False: Accepted is False, or Unknown Pending
	ReasonDriftDetected     = "DriftDetected"     // False on Ready, True on Drifted: drift: Report found drift
)

// Applied reasons.
const (
	ReasonApplied              = "Applied"
	ReasonInvalidSpec          = "InvalidSpec"
	ReasonProtectedNamespace   = "ProtectedNamespace"
	ReasonKindNotServed        = "KindNotServed"
	ReasonKindNotPermitted     = "KindNotPermitted"
	ReasonNameConflict         = "NameConflict"
	ReasonApplyFailed          = "ApplyFailed"
	ReasonTetragonTierRequired = "TetragonTierRequired"
	// ReasonShadowUnsafe (design §16.3 item 8): Cilium forces enableDefaultDeny
	// to true when the agent option enable-non-default-deny-policies is false, so
	// a candidate would enforce. A missing or unreadable value counts as false.
	// The operator then renders no candidate and deletes any existing candidate
	// child.
	ReasonShadowUnsafe = "ShadowUnsafe"
)

// Accepted reasons.
const (
	ReasonAccepted            = "Accepted"
	ReasonChildInvalid        = "ChildInvalid"
	ReasonRouteRejected       = "RouteRejected"
	ReasonRouteUnresolvedRefs = "RouteUnresolvedRefs"
	ReasonRouteUnclaimed      = "RouteUnclaimed"
	ReasonTetragonLoadError   = "TetragonLoadError"
	ReasonTetragonPartial     = "TetragonPartial"
	ReasonTetragonModeDrift   = "TetragonModeDrift"
	ReasonPending             = "Pending"
	ReasonNotValidated        = "NotValidated"
	ReasonNotVerifiable       = "NotVerifiable"
)

// Drifted reasons (ReasonDriftDetected and ReasonDriftFight are shared with Ready).
const (
	ReasonNoDrift = "NoDrift"
)

// ReasonInfo documents one reason for `nomo explain`.
type ReasonInfo struct {
	Reason    string
	Condition string
	Status    metav1.ConditionStatus
	Summary   string
}

// Reasons lists every condition reason the operator writes, with a fixed summary.
var Reasons = []ReasonInfo{
	{ReasonReady, ConditionReady, metav1.ConditionTrue, "Applied, accepted by the controller, and not drifted."},
	{ReasonAppliedUnverified, ConditionReady, metav1.ConditionTrue, "Applied, but the controller gave no verdict (validator off or not verifiable)."},
	{ReasonUnguarded, ConditionReady, metav1.ConditionTrue, "Ready, but admissionPolicy.required is false, so the VAPs are not checked."},
	{ReasonGuardMissing, ConditionReady, metav1.ConditionFalse, "A Nomothetes VAP or binding is missing, Warn-only, narrowed or edited. Nothing is written until it matches."},
	{ReasonDriftFight, ConditionReady, metav1.ConditionFalse, "Five drift corrections in an hour. Correction stopped; another writer is fighting the operator."},
	{ReasonSuspended, ConditionReady, metav1.ConditionFalse, "spec.suspend is true. The operator does not write children."},
	{ReasonNotApplied, ConditionReady, metav1.ConditionFalse, "Applied is False. See the Applied condition."},
	{ReasonNotAccepted, ConditionReady, metav1.ConditionFalse, "Accepted is False or still Pending. See the Accepted condition."},
	{ReasonDriftDetected, ConditionReady, metav1.ConditionFalse, "drift: Report found a child that differs from the rendered object."},
	{ReasonApplied, ConditionApplied, metav1.ConditionTrue, "Every child matches the rendered object."},
	{ReasonInvalidSpec, ConditionApplied, metav1.ConditionFalse, "The renderer rejected the spec. See lastFailure."},
	{ReasonProtectedNamespace, ConditionApplied, metav1.ConditionFalse, "The target is a protected namespace and the allow-protected override is absent."},
	{ReasonKindNotServed, ConditionApplied, metav1.ConditionFalse, "The cluster does not serve the child kind."},
	{ReasonKindNotPermitted, ConditionApplied, metav1.ConditionFalse, "The operator's RBAC does not allow writing the child kind (family not enabled)."},
	{ReasonNameConflict, ConditionApplied, metav1.ConditionFalse, "An object with the child's name exists and is not owned by this policy, and adoption was not granted."},
	{ReasonApplyFailed, ConditionApplied, metav1.ConditionFalse, "The API server rejected the child (Strict validation, warning, or missing field)."},
	{ReasonTetragonTierRequired, ConditionApplied, metav1.ConditionFalse, "A Tetragon policy with enforcement actions needs the gRPC tier."},
	{ReasonShadowUnsafe, ConditionApplied, metav1.ConditionFalse, "Cilium enable-non-default-deny-policies is off or unknown, so a candidate would enforce. No candidate is rendered, and an existing candidate child is deleted."},
	{ReasonDriftDetected, ConditionDrifted, metav1.ConditionTrue, "A child differs from the rendered object."},
	{ReasonDriftFight, ConditionDrifted, metav1.ConditionTrue, "A child keeps drifting after five corrections in an hour."},
	{ReasonNoDrift, ConditionDrifted, metav1.ConditionFalse, "Every child matches the rendered object."},
	{ReasonAccepted, ConditionAccepted, metav1.ConditionTrue, "The controller accepted every child (for Cilium: Valid=True)."},
	{ReasonChildInvalid, ConditionAccepted, metav1.ConditionFalse, "Cilium reported Valid=False for the child or its probe. The enforced child is unchanged."},
	{ReasonRouteRejected, ConditionAccepted, metav1.ConditionFalse, "The Gateway controller rejected the route."},
	{ReasonRouteUnresolvedRefs, ConditionAccepted, metav1.ConditionFalse, "The route has unresolved references."},
	{ReasonRouteUnclaimed, ConditionAccepted, metav1.ConditionFalse, "No Gateway controller reported status for the route within 2 minutes."},
	{ReasonTetragonLoadError, ConditionAccepted, metav1.ConditionFalse, "Tetragon failed to load the new revision; the old one is kept."},
	{ReasonTetragonPartial, ConditionAccepted, metav1.ConditionFalse, "Tetragon loaded the policy on some nodes only."},
	{ReasonTetragonModeDrift, ConditionAccepted, metav1.ConditionFalse, "A node runs the policy in a different mode than rendered."},
	{ReasonPending, ConditionAccepted, metav1.ConditionUnknown, "Waiting for the controller's verdict. After the 2-minute probe timeout the update stays held and is probed again."},
	{ReasonNotValidated, ConditionAccepted, metav1.ConditionUnknown, "The Cilium policy validator is off, so the child was written without a verdict."},
	{ReasonNotVerifiable, ConditionAccepted, metav1.ConditionUnknown, "An observe-only Tetragon policy cannot be verified without gRPC."},
}

// LookupReason returns the first ReasonInfo with the given reason.
func LookupReason(reason string) (ReasonInfo, bool) {
	for _, r := range Reasons {
		if r.Reason == reason {
			return r, true
		}
	}
	return ReasonInfo{}, false
}
