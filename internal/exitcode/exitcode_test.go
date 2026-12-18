package exitcode

import (
	"errors"
	"fmt"
	"testing"
)

func TestCodesMatchTheDesign(t *testing.T) {
	want := map[int]string{0: "pass", 1: "blocking", 2: "usage", 3: "inconclusive", 4: "environment", 5: "plan refused", 6: "partial fan-out"}
	for code, name := range want {
		if got := Name(code); got != name {
			t.Errorf("Name(%d) = %q, want %q", code, got, name)
		}
	}
	if Pass != 0 || Blocking != 1 || Usage != 2 || Inconclusive != 3 || Environment != 4 || PlanRefused != 5 || PartialFanOut != 6 {
		t.Fatal("exit code constants changed")
	}
	if Name(42) != "unknown" {
		t.Fatal("Name(42) must be unknown")
	}
}

func TestErrorWrapsAndCarriesCode(t *testing.T) {
	base := errors.New("boom")
	err := fmt.Errorf("context: %w", New(PlanRefused, base))
	if Code(err) != PlanRefused {
		t.Fatalf("Code = %d, want %d", Code(err), PlanRefused)
	}
	if !errors.Is(err, base) {
		t.Fatal("errors.Is must see the wrapped error")
	}
}

func TestCodeDefaults(t *testing.T) {
	if Code(nil) != Pass {
		t.Fatal("Code(nil) must be Pass")
	}
	if Code(errors.New("plain")) != Environment {
		t.Fatal("an untyped error must map to Environment")
	}
	if Code(Usagef("bad flag %q", "--x")) != Usage {
		t.Fatal("Usagef must map to Usage")
	}
}

func TestPrinted(t *testing.T) {
	err := Printed(Blocking)
	var e *Error
	if !errors.As(err, &e) || !e.Printed || e.Code != Blocking {
		t.Fatalf("Printed(Blocking) = %#v", err)
	}
	if Printed(Pass) != nil {
		t.Fatal("Printed(Pass) must be nil")
	}
}
