package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// TestCheckCommandNamesWhatInconclusiveClears: check applies no consent, so a
// cannot-evaluate result exits 3 and stays incomplete. Its output names the
// plan consent that clears it (design §16.3 item 4).
func TestCheckCommandNamesWhatInconclusiveClears(t *testing.T) {
	_, path := checkDocs(t, apiIngressMP)
	f := standardFixture(t)
	f.core = nil // no nomothetes-info: EVAL-004
	k := f.kube(t)

	code, out, _ := runCheckCommand(t, k, path, "--context", "c", "-o", "json")
	var env struct {
		Complete bool `json:"complete"`
		ExitCode int  `json:"exitCode"`
		Findings []struct {
			Code      string `json:"code"`
			Consent   string `json:"consent"`
			Consented bool   `json:"consented"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if code != exitcode.Inconclusive || env.ExitCode != exitcode.Inconclusive || env.Complete {
		t.Fatalf("check must exit 3 and stay incomplete: code %d, envelope %+v", code, env)
	}
	if len(env.Findings) != 1 || env.Findings[0].Code != "EVAL-004" || env.Findings[0].Consent != "inconclusive" || env.Findings[0].Consented {
		t.Fatalf("findings = %+v; want EVAL-004 with consent inconclusive, not consented", env.Findings)
	}

	_, table, _ := runCheckCommand(t, k, path, "--context", "c", "-o", "table")
	for _, want := range []string{
		"Cannot evaluate, plan --accept inconclusive clears: EVAL-004\n",
		"exit 3 (inconclusive)\n",
	} {
		if !strings.Contains(table, want) {
			t.Errorf("table lacks %q:\n%s", want, table)
		}
	}
	if strings.Contains(table, "no consent clears") {
		t.Errorf("EVAL-004 takes the consent inconclusive:\n%s", table)
	}

	_, help, _ := runCheckCommand(t, k, "--help")
	for _, want := range []string{"check takes no --accept", "plan --accept inconclusive", "check still exits 3"} {
		if !strings.Contains(help, want) {
			t.Errorf("help lacks %q:\n%s", want, help)
		}
	}
}

// TestCheckInconclusiveSplitsByCatalogue: whether --accept inconclusive clears
// a finding comes from the catalogue, as in findings.ApplyConsents, never from
// the finding. VER-999 stands in for a trust finding (VER-001 in M0.05,
// WAVE-002 in M0.07) and claims the consent: check never emits such a
// finding, but the table must not promise that a consent clears it.
func TestCheckInconclusiveSplitsByCatalogue(t *testing.T) {
	forged := findings.Finding{Code: "VER-999", Severity: findings.Inconclusive, Consent: findings.ConsentInconclusive}
	fs := []findings.Finding{
		findings.New(findings.EVAL004, findings.Observed{}),
		findings.New(findings.EVAL001, findings.Observed{Name: "a"}),
		findings.New(findings.EVAL001, findings.Observed{Name: "b"}),
		forged,
		findings.New(findings.CNP001, findings.Observed{}),
	}
	clearable, other := checkInconclusive(fs)
	if strings.Join(clearable, ",") != "EVAL-001,EVAL-004" || strings.Join(other, ",") != "VER-999" {
		t.Fatalf("clearable %v, other %v; want [EVAL-001 EVAL-004] and [VER-999]", clearable, other)
	}

	env := envelope.New("CheckResult", envelope.Estimate, envelope.DataPathAPIServer)
	env.Findings = fs
	var b strings.Builder
	if err := checkTable(env)(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Cannot evaluate, plan --accept inconclusive clears: EVAL-001, EVAL-004\n",
		"Cannot evaluate, no consent clears: VER-999\n",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, b.String())
		}
	}

	none := envelope.New("CheckResult", envelope.Estimate, envelope.DataPathAPIServer)
	none.Findings = []findings.Finding{findings.New(findings.CNP001, findings.Observed{})}
	b.Reset()
	if err := checkTable(none)(&b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Cannot evaluate") {
		t.Errorf("no finding is inconclusive, so no line:\n%s", b.String())
	}
}
