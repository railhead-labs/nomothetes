// Package findings defines finding codes, severities, plan consents, the
// .nomo/ignore.yaml file and the mapping from findings to exit codes.
package findings

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/exitcode"
)

// Observed holds every string of a finding that nomo did not compute. The
// output layer sanitizes it like all other strings.
type Observed struct {
	File      string `json:"file,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

// Finding is one result of lint, classify, check, plan or verify.
type Finding struct {
	Code      Code     `json:"code"`
	Severity  Severity `json:"severity"`
	Consent   Consent  `json:"consent,omitempty"`
	Consented bool     `json:"consented"`
	// Message is the catalogue Title: fixed text computed by nomo.
	Message string `json:"message"`
	// Line is the 1-based line of the document in Observed.File, when known.
	Line     int      `json:"line,omitempty"`
	Observed Observed `json:"observed"`
}

// New builds a finding from the catalogue. It panics on an unknown code,
// which is a programming error caught by tests.
func New(code Code, obs Observed) Finding {
	e, ok := Lookup(code)
	if !ok {
		panic(fmt.Sprintf("findings: unknown code %q", code))
	}
	return Finding{Code: code, Severity: e.Severity, Consent: e.Consent, Message: e.Title, Observed: obs}
}

// ApplyConsents marks a finding Consented when given holds the consent that
// the catalogue entry of its code names. The consent comes from the
// catalogue, not from the finding, so a hand-built finding cannot take a
// consent its code does not have: ConsentInconclusive never clears VER-001
// or WAVE-002, and an unknown code is never consented. plan and apply pass
// the --accept consents. verify, the only command that takes consents from
// a consents annotation, passes ConsentsFor(entries,
// render.DesiredSpecHash(spec)) of the changed spec.
func ApplyConsents(fs []Finding, given []Consent) []Finding {
	out := slices.Clone(fs)
	for i := range out {
		e, ok := Lookup(out[i].Code)
		if ok && e.Consent != "" && slices.Contains(given, e.Consent) {
			out[i].Consented = true
		}
	}
	return out
}

// FailOn is the --fail-on threshold.
type FailOn string

const (
	FailOnBlocking FailOn = "blocking" // default
	FailOnWarning  FailOn = "warning"  // review_required and warning also fail
)

// ParseFailOn parses a --fail-on value.
func ParseFailOn(s string) (FailOn, error) {
	switch FailOn(s) {
	case FailOnBlocking, FailOnWarning:
		return FailOn(s), nil
	}
	return "", fmt.Errorf("--fail-on must be blocking or warning, not %q", s)
}

// ExitCode maps findings to an exit code: 1 for any blocking finding without
// consent (or any review_required or warning finding under FailOnWarning),
// otherwise 3 if any finding is inconclusive, otherwise 0. A consented
// inconclusive finding still gives 3: nomo still cannot evaluate that part,
// and the consent only lets plan write a plan file (see Cleared).
func ExitCode(fs []Finding, failOn FailOn) int {
	inconclusive := false
	for _, f := range fs {
		switch f.Severity {
		case Blocking:
			if !f.Consented {
				return exitcode.Blocking
			}
		case ReviewRequired, Warning:
			if failOn == FailOnWarning {
				return exitcode.Blocking
			}
		case Inconclusive:
			inconclusive = true
		}
	}
	if inconclusive {
		return exitcode.Inconclusive
	}
	return exitcode.Pass
}

// Cleared reports whether fs lets `plan` write a plan file and lets `apply`
// go ahead: ExitCode is 0, or it is 3 and every inconclusive finding is
// consented (only the EVAL-* codes take ConsentInconclusive). plan then
// exits 3 and still writes the file; apply recomputes the findings with the
// plan's consents and checks Cleared again (design §16.3 item 4).
func Cleared(fs []Finding, failOn FailOn) bool {
	switch ExitCode(fs, failOn) {
	case exitcode.Pass:
		return true
	case exitcode.Inconclusive:
		for _, f := range fs {
			if f.Severity == Inconclusive && !f.Consented {
				return false
			}
		}
		return true
	}
	return false
}

var severityRank = map[Severity]int{Blocking: 0, Inconclusive: 1, ReviewRequired: 2, Warning: 3, Info: 4}

// Sort orders findings by severity, then file, line and code.
func Sort(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(severityRank[a.Severity], severityRank[b.Severity]),
			cmp.Compare(a.Observed.File, b.Observed.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Code, b.Code),
		)
	})
}
