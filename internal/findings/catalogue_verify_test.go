package findings

import "testing"

func TestVER001IsInconclusive(t *testing.T) {
	e, ok := Lookup(VER001)
	if !ok || e.Severity != Inconclusive || e.Consent != "" || e.Milestone != "M0" {
		t.Fatalf("VER-001 = %+v, %v", e, ok)
	}
	if ExitCode([]Finding{New(VER001, Observed{})}, FailOnBlocking) != 3 {
		t.Fatal("VER-001 must map to exit 3")
	}
}

// Design §16.3 item 4: `inconclusive` clears only the EVAL-* codes. A trust
// finding keeps its own rule, so no consent, from --accept or from the
// consents annotation, lets a VER-001 run pass.
func TestNoConsentClearsVER001(t *testing.T) {
	fs := ApplyConsents([]Finding{New(VER001, Observed{})}, PlanConsents)
	if fs[0].Consented || Cleared(fs, FailOnBlocking) || ExitCode(fs, FailOnBlocking) != 3 {
		t.Fatalf("VER-001 with every consent = %+v", fs)
	}
}
