package v1alpha1

import (
	"regexp"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// metav1.Condition requires reasons to match this pattern.
var reasonRE = regexp.MustCompile(`^[A-Za-z]([A-Za-z0-9_,:]*[A-Za-z0-9_])?$`)

func TestReasonsAreValidAndUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Reasons {
		if !reasonRE.MatchString(r.Reason) {
			t.Errorf("reason %q does not match the metav1.Condition pattern", r.Reason)
		}
		key := r.Condition + "/" + string(r.Status) + "/" + r.Reason
		if seen[key] {
			t.Errorf("duplicate reason entry %s", key)
		}
		seen[key] = true
		if r.Summary == "" {
			t.Errorf("reason %s has no summary", key)
		}
		switch r.Condition {
		case ConditionReady, ConditionApplied, ConditionAccepted, ConditionDrifted:
		default:
			t.Errorf("reason %s names unknown condition %q", r.Reason, r.Condition)
		}
	}
}

func TestLookupReason(t *testing.T) {
	r, ok := LookupReason(ReasonGuardMissing)
	if !ok || r.Condition != ConditionReady || r.Status != metav1.ConditionFalse {
		t.Fatalf("LookupReason(GuardMissing) = %+v, %v", r, ok)
	}
	if _, ok := LookupReason("NoSuchReason"); ok {
		t.Fatal("LookupReason should fail for an unknown reason")
	}
}

func TestEveryAcceptedReasonFromTheDesignIsPresent(t *testing.T) {
	for _, want := range []string{
		ReasonAccepted, ReasonChildInvalid, ReasonRouteRejected, ReasonRouteUnresolvedRefs,
		ReasonRouteUnclaimed, ReasonTetragonLoadError, ReasonTetragonPartial,
		ReasonTetragonModeDrift, ReasonPending, ReasonNotValidated, ReasonNotVerifiable,
	} {
		r, ok := LookupReason(want)
		if !ok || r.Condition != ConditionAccepted {
			t.Errorf("Accepted reason %q missing", want)
		}
	}
}
