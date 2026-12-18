package controller

import (
	"regexp"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/sanitize"
)

// MaxMessageLength caps condition, lastFailure and Event messages.
const MaxMessageLength = 1024

// cond is one condition value.
type cond struct {
	Status  metav1.ConditionStatus
	Reason  string
	Message string
}

func condTrue(reason, msg string) *cond {
	return &cond{Status: metav1.ConditionTrue, Reason: reason, Message: msg}
}

func condFalse(reason, msg string) *cond {
	return &cond{Status: metav1.ConditionFalse, Reason: reason, Message: msg}
}

func condUnknown(reason, msg string) *cond {
	return &cond{Status: metav1.ConditionUnknown, Reason: reason, Message: msg}
}

// outcome is what one reconcile decided. A nil condition, or setChildren
// false, leaves that part of the status as it was, with its old
// observedGeneration, so gates can see it was not evaluated.
type outcome struct {
	guard        nomoinfo.GuardState
	guardMessage string
	suspended    bool

	applied  *cond
	accepted *cond
	drifted  *cond

	setChildren    bool
	children       []v1alpha1.ChildStatus
	candidateSince *metav1.Time

	// drift replaces status.drift when non-nil.
	drift *v1alpha1.DriftStatus
	// failure is recorded in status.lastFailure when non-nil.
	failure *cond
}

// fail records a failure condition both as the given condition and as
// lastFailure.
func (o *outcome) fail(c *cond) *cond {
	o.failure = c
	return c
}

// ready derives the Ready condition (design §3 step 8). Every guard state the
// pass stops at (GuardResult.Blocked: all but Guarded and Unguarded, the zero
// value included) is GuardMissing.
func ready(o *outcome) cond {
	switch {
	case admission.GuardResult{State: o.guard}.Blocked():
		return cond{metav1.ConditionFalse, v1alpha1.ReasonGuardMissing, o.guardMessage}
	case o.suspended:
		return cond{metav1.ConditionFalse, v1alpha1.ReasonSuspended, "spec.suspend is true; children are not written"}
	case o.applied == nil || o.applied.Status != metav1.ConditionTrue:
		msg := "Applied is not True"
		if o.applied != nil {
			msg = "Applied is False (" + o.applied.Reason + "): " + o.applied.Message
		}
		return cond{metav1.ConditionFalse, v1alpha1.ReasonNotApplied, msg}
	case o.drifted != nil && o.drifted.Reason == v1alpha1.ReasonDriftFight:
		return cond{metav1.ConditionFalse, v1alpha1.ReasonDriftFight, o.drifted.Message}
	case o.drifted != nil && o.drifted.Status == metav1.ConditionTrue:
		return cond{metav1.ConditionFalse, v1alpha1.ReasonDriftDetected, o.drifted.Message}
	case o.accepted == nil:
		return cond{metav1.ConditionFalse, v1alpha1.ReasonNotAccepted, "no verdict yet"}
	case o.accepted.Status == metav1.ConditionFalse,
		o.accepted.Status == metav1.ConditionUnknown && o.accepted.Reason == v1alpha1.ReasonPending:
		return cond{metav1.ConditionFalse, v1alpha1.ReasonNotAccepted, "Accepted is " + string(o.accepted.Status) + " (" + o.accepted.Reason + "): " + o.accepted.Message}
	}
	c := cond{metav1.ConditionTrue, v1alpha1.ReasonReady, "applied and accepted by the controller"}
	if o.accepted.Status == metav1.ConditionUnknown {
		c.Reason = v1alpha1.ReasonAppliedUnverified
		c.Message = "applied without a controller verdict (" + o.accepted.Reason + ")"
	}
	if o.guard == nomoinfo.GuardUnguarded {
		c.Reason = v1alpha1.ReasonUnguarded
		c.Message += "; admissionPolicy.required is false, so the VAPs are not checked"
	}
	return c
}

// cleanMessage sanitizes a message and caps it at MaxMessageLength bytes
// without splitting a UTF-8 character.
func cleanMessage(s string) string {
	s, _ = sanitize.String(s)
	if len(s) <= MaxMessageLength {
		return s
	}
	cut := MaxMessageLength
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut]
}

// setStatus projects o onto p's status. It does not write anything.
func setStatus(p v1alpha1.PolicyObject, o *outcome, now time.Time) {
	st := p.PolicyStatus()
	gen := p.GetGeneration()
	set := func(condType string, c cond) {
		meta.SetStatusCondition(&st.Conditions, metav1.Condition{
			Type:               condType,
			Status:             c.Status,
			Reason:             c.Reason,
			Message:            cleanMessage(c.Message),
			ObservedGeneration: gen,
			LastTransitionTime: metav1.NewTime(now),
		})
	}
	if o.applied != nil {
		set(v1alpha1.ConditionApplied, *o.applied)
	}
	if o.accepted != nil {
		set(v1alpha1.ConditionAccepted, *o.accepted)
	}
	if o.drifted != nil {
		set(v1alpha1.ConditionDrifted, *o.drifted)
	}
	set(v1alpha1.ConditionReady, ready(o))
	st.ObservedGeneration = gen
	if o.setChildren {
		st.Children = o.children
		st.CandidateSince = o.candidateSince
	}
	if o.drift != nil {
		st.Drift = o.drift
	}
	st.AppliedBy = appliedByFrom(p.GetAnnotations(), p.PolicySpec())
	if o.failure != nil {
		recordFailure(st, gen, now, o.failure.Reason, cleanMessage(o.failure.Message))
	}
}

// recordFailure sets lastFailure unless it already records the same
// generation, reason and message, so a repeated failure keeps its first time.
// lastFailure is never cleared.
func recordFailure(st *v1alpha1.ManagedPolicyStatus, gen int64, now time.Time, reason, msg string) {
	if f := st.LastFailure; f != nil && f.Generation == gen && f.Reason == reason && f.Message == msg {
		return
	}
	st.LastFailure = &v1alpha1.Failure{Generation: gen, Time: metav1.NewTime(now), Reason: reason, Message: msg}
}

var planHashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// appliedByFrom copies the applied-by, consents and plan-hash annotations.
// The authorizer VAP checks applied-by (M0.04). Consents are bound to content
// (design §16.3 items 3 and 4), so only the entries bound to spec are copied
// (see boundConsents). The copy is a record: the operator decides nothing from
// it. Only nomo verify takes consents from the annotation; nomo apply writes
// it from --accept and replaces any existing value. A malformed consents or
// plan-hash value is left out rather than copied.
func appliedByFrom(ann map[string]string, spec *v1alpha1.ManagedPolicySpec) *v1alpha1.AppliedBy {
	user := ann[v1alpha1.AnnotationAppliedBy]
	rawConsents := ann[v1alpha1.AnnotationConsents]
	hash := ann[v1alpha1.AnnotationPlanHash]
	if user == "" && rawConsents == "" && hash == "" {
		return nil
	}
	out := &v1alpha1.AppliedBy{}
	if user != "" {
		out.User = cleanMessage(user)
	}
	out.Consents = boundConsents(rawConsents, spec)
	if planHashRE.MatchString(hash) {
		out.PlanHash = hash
	}
	return out
}

// boundConsents returns the consents of the annotation value raw whose
// entries are bound to render.DesiredSpecHash(spec), sorted, or nil. An entry
// bound to an earlier spec (one changed without nomo apply, such as by a
// GitOps merge) stays in the annotation but is not listed, so status never
// shows a consent for content it never saw. A value that does not parse
// (the unbound form "widening,adopt" included) or a spec that cannot be
// hashed gives nil: lint reports the first (SPEC-002), the renderer the
// second (InvalidSpec).
func boundConsents(raw string, spec *v1alpha1.ManagedPolicySpec) []string {
	if raw == "" {
		return nil
	}
	entries, err := findings.ParseConsentAnnotation(raw)
	if err != nil {
		return nil
	}
	h, err := render.DesiredSpecHash(spec)
	if err != nil {
		return nil
	}
	var out []string
	for _, c := range findings.ConsentsFor(entries, h) {
		out = append(out, string(c))
	}
	return out
}
