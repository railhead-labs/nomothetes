package admission

import (
	"context"
	"testing"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

func TestMismatchString(t *testing.T) {
	m := Mismatch{Policy: PolicyAuthorizer, Field: "binding.validationActions", Detail: "Deny not present"}
	if m.String() != "nomothetes-authorizer: binding.validationActions: Deny not present" {
		t.Fatalf("String = %q", m.String())
	}
	m.Detail = ""
	if m.String() != "nomothetes-authorizer: binding.validationActions" {
		t.Fatalf("String = %q", m.String())
	}
}

func TestGuardResultBlocked(t *testing.T) {
	if !(GuardResult{State: nomoinfo.GuardMissing}).Blocked() {
		t.Fatal("GuardMissing must block")
	}
	if (GuardResult{State: nomoinfo.GuardUnguarded}).Blocked() || (GuardResult{State: nomoinfo.GuardGuarded}).Blocked() {
		t.Fatal("Guarded and Unguarded must not block")
	}
}

func TestGuardFunc(t *testing.T) {
	var g Guard = GuardFunc(func(context.Context) (GuardResult, error) {
		return GuardResult{State: nomoinfo.GuardGuarded}, nil
	})
	r, err := g.Check(context.Background())
	if err != nil || r.State != nomoinfo.GuardGuarded {
		t.Fatalf("Check = %+v, %v", r, err)
	}
}

func TestPolicyNames(t *testing.T) {
	if len(PolicyNames) != 3 || PolicyNames[0] != "nomothetes-authorizer" || PolicyNames[1] != "nomothetes-children-guard" || PolicyNames[2] != "nomothetes-crd-guard" {
		t.Fatalf("PolicyNames = %v", PolicyNames)
	}
}

// Blocked is the gate the reconciler checks before every write, so it fails
// closed: only Guarded and Unguarded allow writes (design §16.3 item 8).
func TestGuardResultBlockedFailsClosed(t *testing.T) {
	for _, s := range []nomoinfo.GuardState{"", "Bogus", "guarded", "unguarded", " Guarded"} {
		if !(GuardResult{State: s}).Blocked() {
			t.Errorf("state %q must block", s)
		}
	}
	if !(GuardResult{}).Blocked() {
		t.Error("the zero GuardResult must block")
	}
}
