package classify

import (
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
)

func TestLabelRequirements(t *testing.T) {
	cases := []struct {
		label    Label
		measured bool
		code     findings.Code
		hasCode  bool
	}{
		{FirstPolicy, true, findings.CLS001, true},
		{SelectorAdds, true, findings.CLS001, true},
		{TetragonEnforce, true, findings.CLS001, true},
		{Narrowing, false, findings.CLS002, true},
		{DenyOrL7, false, findings.CLS003, true},
		{Removal, false, findings.REV001, true},
		{Revert, false, findings.REV001, true},
		{WidenOnly, false, "", false},
		{Route, false, "", false},
	}
	for _, c := range cases {
		if c.label.NeedsMeasuredEvidence() != c.measured {
			t.Errorf("%s: NeedsMeasuredEvidence = %v", c.label, !c.measured)
		}
		code, ok := c.label.Finding()
		if code != c.code || ok != c.hasCode {
			t.Errorf("%s: Finding = %s %v", c.label, code, ok)
		}
	}
}

func TestResultHas(t *testing.T) {
	r := Result{Labels: []Label{DenyOrL7, FirstPolicy}}
	if !r.Has(FirstPolicy) || r.Has(Narrowing) {
		t.Fatal("Has is wrong")
	}
}
