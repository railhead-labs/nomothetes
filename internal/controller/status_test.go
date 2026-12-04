package controller

import (
	"slices"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/render"
)

func full() *outcome {
	return &outcome{
		guard:    nomoinfo.GuardGuarded,
		applied:  condTrue(v1alpha1.ReasonApplied, "ok"),
		accepted: condTrue(v1alpha1.ReasonAccepted, "ok"),
		drifted:  condFalse(v1alpha1.ReasonNoDrift, "ok"),
	}
}

func TestReadyPrecedence(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(o *outcome)
		status metav1.ConditionStatus
		reason string
	}{
		{"all good", func(o *outcome) {}, metav1.ConditionTrue, v1alpha1.ReasonReady},
		{"guard missing wins", func(o *outcome) { o.guard = nomoinfo.GuardMissing; o.suspended = true }, metav1.ConditionFalse, v1alpha1.ReasonGuardMissing},
		{"suspended", func(o *outcome) { o.suspended = true }, metav1.ConditionFalse, v1alpha1.ReasonSuspended},
		{"not applied", func(o *outcome) { o.applied = condFalse(v1alpha1.ReasonNameConflict, "x") }, metav1.ConditionFalse, v1alpha1.ReasonNotApplied},
		{"applied unknown", func(o *outcome) { o.applied = nil }, metav1.ConditionFalse, v1alpha1.ReasonNotApplied},
		{"drift fight beats drift", func(o *outcome) {
			o.drifted = condTrue(v1alpha1.ReasonDriftFight, "x")
		}, metav1.ConditionFalse, v1alpha1.ReasonDriftFight},
		{"drift detected", func(o *outcome) { o.drifted = condTrue(v1alpha1.ReasonDriftDetected, "x") }, metav1.ConditionFalse, v1alpha1.ReasonDriftDetected},
		{"child invalid", func(o *outcome) { o.accepted = condFalse(v1alpha1.ReasonChildInvalid, "x") }, metav1.ConditionFalse, v1alpha1.ReasonNotAccepted},
		{"pending", func(o *outcome) { o.accepted = condUnknown(v1alpha1.ReasonPending, "x") }, metav1.ConditionFalse, v1alpha1.ReasonNotAccepted},
		{"not validated", func(o *outcome) { o.accepted = condUnknown(v1alpha1.ReasonNotValidated, "x") }, metav1.ConditionTrue, v1alpha1.ReasonAppliedUnverified},
		{"unguarded", func(o *outcome) { o.guard = nomoinfo.GuardUnguarded }, metav1.ConditionTrue, v1alpha1.ReasonUnguarded},
		{"unguarded and unverified", func(o *outcome) {
			o.guard = nomoinfo.GuardUnguarded
			o.accepted = condUnknown(v1alpha1.ReasonNotValidated, "x")
		}, metav1.ConditionTrue, v1alpha1.ReasonUnguarded},
		// The early exits of reconcile (design §3 steps 1 and 2) decide no
		// Applied, Accepted or Drifted: those conditions stay nil.
		{"suspended early exit", func(o *outcome) {
			*o = outcome{guard: nomoinfo.GuardGuarded, suspended: true}
		}, metav1.ConditionFalse, v1alpha1.ReasonSuspended},
		{"suspended early exit while unguarded", func(o *outcome) {
			*o = outcome{guard: nomoinfo.GuardUnguarded, suspended: true}
		}, metav1.ConditionFalse, v1alpha1.ReasonSuspended},
		{"guard blocked early exit", func(o *outcome) {
			*o = outcome{guard: nomoinfo.GuardMissing, guardMessage: "binding nomothetes-children-guard is missing"}
		}, metav1.ConditionFalse, v1alpha1.ReasonGuardMissing},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := full()
			c.mutate(o)
			got := ready(o)
			if got.Status != c.status || got.Reason != c.reason {
				t.Fatalf("ready = %s %s (%s), want %s %s", got.Status, got.Reason, got.Message, c.status, c.reason)
			}
		})
	}
	// The GuardMissing message is the guard's own.
	blocked := outcome{guard: nomoinfo.GuardMissing, guardMessage: "binding nomothetes-children-guard is missing"}
	if got := ready(&blocked); got.Message != blocked.guardMessage {
		t.Fatalf("GuardMissing message = %q, want %q", got.Message, blocked.guardMessage)
	}
}

// admission.GuardResult.Blocked() is true for every state but Guarded and
// Unguarded, and the pass then stops before it writes. Ready must name that
// cause, GuardMissing with the guard's message, for every blocking state, not
// only for the GuardMissing value.
func TestReadyReportsEveryBlockedGuard(t *testing.T) {
	for name, state := range map[string]nomoinfo.GuardState{"zero value": "", "unrecognised": "Degraded"} {
		t.Run(name, func(t *testing.T) {
			o := &outcome{guard: state, guardMessage: "a Nomothetes VAP or binding does not match"}
			got := ready(o)
			if got.Status != metav1.ConditionFalse || got.Reason != v1alpha1.ReasonGuardMissing || got.Message != o.guardMessage {
				t.Fatalf("ready = %s %s (%s), want False %s (%s)", got.Status, got.Reason, got.Message, v1alpha1.ReasonGuardMissing, o.guardMessage)
			}
		})
	}
}

func TestSetStatusStampsGenerationAndKeepsUntouchedConditions(t *testing.T) {
	mp := &v1alpha1.ManagedPolicy{}
	mp.Generation = 4
	old := metav1.Condition{Type: v1alpha1.ConditionAccepted, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonAccepted, ObservedGeneration: 3}
	mp.Status.Conditions = []metav1.Condition{old}
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	o := &outcome{guard: nomoinfo.GuardGuarded, applied: condFalse(v1alpha1.ReasonInvalidSpec, "bad")}
	o.fail(o.applied)
	setStatus(mp, o, now)

	if mp.Status.ObservedGeneration != 4 {
		t.Fatalf("observedGeneration = %d", mp.Status.ObservedGeneration)
	}
	applied := meta.FindStatusCondition(mp.Status.Conditions, v1alpha1.ConditionApplied)
	if applied == nil || applied.Reason != v1alpha1.ReasonInvalidSpec || applied.ObservedGeneration != 4 {
		t.Fatalf("Applied = %+v", applied)
	}
	accepted := meta.FindStatusCondition(mp.Status.Conditions, v1alpha1.ConditionAccepted)
	if accepted.ObservedGeneration != 3 {
		t.Fatal("an untouched condition must keep its old observedGeneration")
	}
	readyC := meta.FindStatusCondition(mp.Status.Conditions, v1alpha1.ConditionReady)
	if readyC.Status != metav1.ConditionFalse || readyC.Reason != v1alpha1.ReasonNotApplied {
		t.Fatalf("Ready = %+v", readyC)
	}
	if f := mp.Status.LastFailure; f == nil || f.Reason != v1alpha1.ReasonInvalidSpec || f.Generation != 4 || !f.Time.Time.Equal(now) {
		t.Fatalf("lastFailure = %+v", f)
	}
}

func TestRecordFailureKeepsTheFirstTimeAndSurvivesSuccess(t *testing.T) {
	st := &v1alpha1.ManagedPolicyStatus{}
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	recordFailure(st, 2, t0, v1alpha1.ReasonNameConflict, "m")
	recordFailure(st, 2, t0.Add(time.Minute), v1alpha1.ReasonNameConflict, "m")
	if !st.LastFailure.Time.Time.Equal(t0) {
		t.Fatal("a repeated failure must keep its first time")
	}
	recordFailure(st, 3, t0.Add(2*time.Minute), v1alpha1.ReasonApplyFailed, "n")
	if st.LastFailure.Reason != v1alpha1.ReasonApplyFailed || st.LastFailure.Generation != 3 {
		t.Fatalf("lastFailure = %+v", st.LastFailure)
	}
	mp := &v1alpha1.ManagedPolicy{Status: *st}
	setStatus(mp, full(), t0.Add(3*time.Minute))
	if mp.Status.LastFailure == nil {
		t.Fatal("a success must not clear lastFailure")
	}
}

func TestCleanMessage(t *testing.T) {
	if got := cleanMessage("a\x1b[31mb\U0000202Ec"); got != "abc" {
		t.Fatalf("cleanMessage = %q", got)
	}
	long := "x" + strings.Repeat("\U0001F600", 400) // 1601 bytes: byte 1024 is inside a rune
	got := cleanMessage(long)
	if len(got) > MaxMessageLength || !strings.HasSuffix(got, "\U0001F600") {
		t.Fatalf("cleanMessage cut a rune or kept %d bytes", len(got))
	}
}

// consentSpec is an MP spec whose resource is a CNP selecting app=<app>.
func consentSpec(app string) *v1alpha1.ManagedPolicySpec {
	return &v1alpha1.ManagedPolicySpec{Resource: &runtime.RawExtension{Raw: []byte(
		`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},` +
			`"spec":{"endpointSelector":{"matchLabels":{"app":"` + app + `"}},"ingress":[{}]}}`)}}
}

// Consents are bound to content (design §16.3 items 3 and 4): status lists
// only the entries whose hash is render.DesiredSpecHash of the current spec.
func TestAppliedByFrom(t *testing.T) {
	spec := consentSpec("api")
	if appliedByFrom(nil, spec) != nil {
		t.Fatal("no annotations means nil")
	}
	h, err := render.DesiredSpecHash(spec)
	if err != nil {
		t.Fatal(err)
	}
	other, err := render.DesiredSpecHash(consentSpec("web"))
	if err != nil {
		t.Fatal(err)
	}
	plan := strings.Repeat("ab", 32)
	ann := map[string]string{
		v1alpha1.AnnotationAppliedBy: "alice\U0000200B",
		// In any order, as a human may write it. narrowing approves other content.
		v1alpha1.AnnotationConsents: "widening@" + h + ",narrowing@" + other + ",inconclusive@" + h + ",adopt@" + h,
		v1alpha1.AnnotationPlanHash: plan,
	}
	got := appliedByFrom(ann, spec)
	if got.User != "alice" || !slices.Equal(got.Consents, []string{"adopt", "inconclusive", "widening"}) || got.PlanHash != plan {
		t.Fatalf("appliedBy = %+v", got)
	}
	if got := appliedByFrom(ann, consentSpec("web")); !slices.Equal(got.Consents, []string{"narrowing"}) {
		t.Fatalf("consents for the other content = %v, want [narrowing]", got.Consents)
	}
	// The hash covers the candidate too: adding one voids every entry.
	withCandidate := consentSpec("api")
	withCandidate.Candidate = consentSpec("api-v2").Resource
	if got := appliedByFrom(ann, withCandidate); got.Consents != nil {
		t.Fatalf("a new candidate must void the consents bound to the old spec: %v", got.Consents)
	}
	if got := appliedByFrom(ann, &v1alpha1.ManagedPolicySpec{}); got.User != "alice" || got.Consents != nil {
		t.Fatalf("a spec that cannot be hashed must list no consent: %+v", got)
	}
	for _, consents := range []string{
		"widening,adopt",                              // the unbound form
		"widening@" + h + ",please@" + h,              // an unknown consent
		"widening@" + h + ", adopt@" + h,              // whitespace
		"widening@sha256:" + strings.Repeat("AB", 32), // an uppercase hash
	} {
		bad := appliedByFrom(map[string]string{
			v1alpha1.AnnotationAppliedBy: "bob",
			v1alpha1.AnnotationConsents:  consents,
			v1alpha1.AnnotationPlanHash:  "XYZ",
		}, spec)
		if bad.User != "bob" || bad.Consents != nil || bad.PlanHash != "" {
			t.Fatalf("malformed values must be left out (%q): %+v", consents, bad)
		}
	}
}
