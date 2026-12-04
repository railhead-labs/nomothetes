package findings

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/exitcode"
)

var codeRE = regexp.MustCompile(`^[A-Z]+-[0-9]{3}$`)

func TestCatalogueIsWellFormed(t *testing.T) {
	seen := map[Code]bool{}
	for _, e := range Catalogue {
		if !codeRE.MatchString(string(e.Code)) {
			t.Errorf("bad code %q", e.Code)
		}
		if seen[e.Code] {
			t.Errorf("duplicate code %q", e.Code)
		}
		seen[e.Code] = true
		switch e.Severity {
		case Blocking, ReviewRequired, Warning, Info, Inconclusive:
		default:
			t.Errorf("%s: bad severity %q", e.Code, e.Severity)
		}
		if e.Consent != "" && !slices.Contains(PlanConsents, e.Consent) {
			t.Errorf("%s: unknown consent %q", e.Code, e.Consent)
		}
		// Blocking findings may take a consent. Inconclusive findings of the
		// evaluation family (EVAL-*) take ConsentInconclusive. Every other
		// inconclusive finding is a trust finding (VER-001, WAVE-002) and takes
		// none. Nothing else takes a consent.
		evaluation := strings.HasPrefix(string(e.Code), "EVAL-")
		switch {
		case e.Severity == Inconclusive && evaluation:
			if e.Consent != ConsentInconclusive {
				t.Errorf("%s: an evaluation finding must take consent %q", e.Code, ConsentInconclusive)
			}
		case e.Severity == Inconclusive:
			if e.Consent != "" {
				t.Errorf("%s: a trust finding takes no consent, not %q", e.Code, e.Consent)
			}
		case e.Consent == ConsentInconclusive:
			t.Errorf("%s: only EVAL-* inconclusive findings take consent %q", e.Code, ConsentInconclusive)
		case e.Consent != "" && e.Severity != Blocking:
			t.Errorf("%s: only blocking findings take a consent", e.Code)
		}
		if e.Title == "" || e.Explain == "" {
			t.Errorf("%s: title and explain are required", e.Code)
		}
		if e.Milestone != "M0" && e.Milestone != "M3" && e.Milestone != "M4" {
			t.Errorf("%s: bad milestone %q", e.Code, e.Milestone)
		}
	}
}

func TestDesignCodesArePresentWithDesignSeverity(t *testing.T) {
	want := map[Code]Severity{
		CNP001: Blocking, CNP002: Blocking, CNP003: Blocking, CNP006: Blocking, CNP008: Blocking, CNP009: Blocking,
		TP001: Blocking, TP002: Blocking, TP004: Blocking, TP006: Blocking, TP007: Blocking,
		GW001: Blocking, GW002: Blocking, GW004: Blocking, GW005: Blocking, GW006: Blocking,
		WAVE001: Blocking, ADOPT001: Blocking, LAYOUT001: Blocking,
		CNP005: ReviewRequired, CNP007: ReviewRequired, CNP010: ReviewRequired, TP008: ReviewRequired,
		CFG001: ReviewRequired, BYPASS001: ReviewRequired,
		TP003: Warning, TP005: Warning, GW003: Warning, REV001: Warning,
		CNP004: Info,
	}
	for code, sev := range want {
		e, ok := Lookup(code)
		if !ok {
			t.Errorf("%s missing", code)
			continue
		}
		if e.Severity != sev {
			t.Errorf("%s severity = %s, want %s", code, e.Severity, sev)
		}
	}
}

func TestEveryPlanConsentExceptUntestedClearsAnM0OrLaterCode(t *testing.T) {
	for _, c := range PlanConsents {
		if c == ConsentUntested { // M1: observe enable on an untested Cilium minor
			continue
		}
		found := false
		for _, e := range Catalogue {
			if e.Consent == c {
				found = true
			}
		}
		if !found {
			t.Errorf("no finding is cleared by consent %q", c)
		}
	}
}

func TestConsentInconclusiveClearsOnlyTheEvaluationFamily(t *testing.T) {
	var cleared []Code
	for _, e := range Catalogue {
		if e.Consent == ConsentInconclusive {
			cleared = append(cleared, e.Code)
		}
	}
	for _, want := range []Code{EVAL001, EVAL002, EVAL003, EVAL004} {
		if !slices.Contains(cleared, want) {
			t.Errorf("consent inconclusive must clear %s", want)
		}
	}
	for _, c := range cleared {
		if !strings.HasPrefix(string(c), "EVAL-") {
			t.Errorf("consent inconclusive must not clear %s", c)
		}
	}
	// ApplyConsents reads the consent from the catalogue, so a finding built
	// by hand cannot borrow it: CNP-002 takes no consent, and an unknown code
	// (here standing in for a trust finding) takes none either.
	forged := New(CNP002, Observed{})
	forged.Consent = ConsentInconclusive
	unknown := Finding{Code: "VER-999", Severity: Inconclusive, Consent: ConsentInconclusive}
	for _, f := range ApplyConsents([]Finding{forged, unknown}, []Consent{ConsentInconclusive}) {
		if f.Consented {
			t.Errorf("%s must not be consented", f.Code)
		}
	}
}

func TestNewFillsFromCatalogue(t *testing.T) {
	f := New(CNP009, Observed{Namespace: "shop", Name: "api"})
	if f.Severity != Blocking || f.Consent != ConsentL7Bypass || f.Message != "L7 filtering is bypassed during evaluation" {
		t.Fatalf("New = %+v", f)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("New with an unknown code must panic")
		}
	}()
	New("XX-999", Observed{})
}

func TestParseAndFormatConsents(t *testing.T) {
	got, err := ParseConsents("widening, l7-bypass,widening,inconclusive")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []Consent{ConsentInconclusive, ConsentL7Bypass, ConsentWidening}) {
		t.Fatalf("ParseConsents = %v", got)
	}
	if FormatConsents([]Consent{ConsentWidening, ConsentAdopt, ConsentWidening}) != "adopt,widening" {
		t.Fatal("FormatConsents is wrong")
	}
	if got, err := ParseConsents(""); err != nil || got != nil {
		t.Fatalf("empty = %v, %v", got, err)
	}
	// The bound annotation form is not an --accept value.
	bound := "widening@sha256:" + strings.Repeat("ab", 32)
	for _, bad := range []string{"drops", "widening,,adopt", "WIDENING", bound} {
		if _, err := ParseConsents(bad); err == nil {
			t.Errorf("ParseConsents(%q) should fail", bad)
		}
	}
}

func TestExitCode(t *testing.T) {
	blocking := New(CNP002, Observed{})
	consentable := New(CNP009, Observed{})
	review := New(CNP005, Observed{})
	warn := New(REV001, Observed{})
	info := New(CNP004, Observed{})
	inconclusive := New(EVAL001, Observed{})

	cases := []struct {
		name   string
		fs     []Finding
		failOn FailOn
		want   int
	}{
		{"none", nil, FailOnBlocking, exitcode.Pass},
		{"info only", []Finding{info}, FailOnWarning, exitcode.Pass},
		{"blocking", []Finding{info, blocking}, FailOnBlocking, exitcode.Blocking},
		{"consented blocking", ApplyConsents([]Finding{consentable}, []Consent{ConsentL7Bypass}), FailOnBlocking, exitcode.Pass},
		{"unconsented blocking", ApplyConsents([]Finding{consentable}, []Consent{ConsentWidening}), FailOnBlocking, exitcode.Blocking},
		{"review passes by default", []Finding{review, warn}, FailOnBlocking, exitcode.Pass},
		{"review fails on warning", []Finding{review}, FailOnWarning, exitcode.Blocking},
		{"warning fails on warning", []Finding{warn}, FailOnWarning, exitcode.Blocking},
		{"inconclusive", []Finding{inconclusive, warn}, FailOnBlocking, exitcode.Inconclusive},
		{"consented inconclusive still exits 3", ApplyConsents([]Finding{inconclusive}, []Consent{ConsentInconclusive}), FailOnBlocking, exitcode.Inconclusive},
		{"blocking beats inconclusive", []Finding{inconclusive, blocking}, FailOnBlocking, exitcode.Blocking},
	}
	for _, c := range cases {
		if got := ExitCode(c.fs, c.failOn); got != c.want {
			t.Errorf("%s: ExitCode = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestCleared(t *testing.T) {
	eval1 := New(EVAL001, Observed{})
	eval4 := New(EVAL004, Observed{})
	// trust stands in for VER-001 and WAVE-002, which later plans add: an
	// inconclusive finding that no consent clears.
	trust := Finding{Code: "VER-999", Severity: Inconclusive}
	consentable := New(CNP009, Observed{})
	review := New(CNP005, Observed{})
	given := []Consent{ConsentInconclusive, ConsentL7Bypass}
	cases := []struct {
		name   string
		fs     []Finding
		failOn FailOn
		want   bool
	}{
		{"no findings", nil, FailOnBlocking, true},
		{"unconsented inconclusive", []Finding{eval1}, FailOnBlocking, false},
		{"every inconclusive consented", ApplyConsents([]Finding{eval1, eval4}, given), FailOnBlocking, true},
		{"a trust finding is never cleared", ApplyConsents([]Finding{eval1, trust}, given), FailOnBlocking, false},
		{"consented blocking and inconclusive", ApplyConsents([]Finding{eval1, consentable}, given), FailOnBlocking, true},
		{"unconsented blocking", ApplyConsents([]Finding{eval1, New(CNP002, Observed{})}, given), FailOnBlocking, false},
		{"review passes by default", ApplyConsents([]Finding{eval1, review}, given), FailOnBlocking, true},
		{"review fails on warning", ApplyConsents([]Finding{eval1, review}, given), FailOnWarning, false},
	}
	for _, c := range cases {
		if got := Cleared(c.fs, c.failOn); got != c.want {
			t.Errorf("%s: Cleared = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseFailOn(t *testing.T) {
	if f, err := ParseFailOn("warning"); err != nil || f != FailOnWarning {
		t.Fatalf("ParseFailOn(warning) = %v, %v", f, err)
	}
	if _, err := ParseFailOn("info"); err == nil {
		t.Fatal("ParseFailOn(info) should fail")
	}
}

func TestSort(t *testing.T) {
	fs := []Finding{
		New(CNP004, Observed{File: "a.yaml"}),
		New(REV001, Observed{File: "a.yaml"}),
		New(CNP002, Observed{File: "b.yaml"}),
		New(CNP001, Observed{File: "b.yaml"}),
		New(EVAL001, Observed{}),
	}
	Sort(fs)
	var got []Code
	for _, f := range fs {
		got = append(got, f.Code)
	}
	want := []Code{CNP001, CNP002, EVAL001, REV001, CNP004}
	if !slices.Equal(got, want) {
		t.Fatalf("Sort = %v, want %v", got, want)
	}
}
