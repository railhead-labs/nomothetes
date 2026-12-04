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
