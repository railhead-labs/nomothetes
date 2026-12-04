package findings

import (
	"fmt"
	"slices"
	"strings"
)

// Consent is a named plan consent, given with `nomo plan --accept`.
type Consent string

// Plan consents (design §6 and §16.3 item 4).
const (
	ConsentWidening        Consent = "widening"
	ConsentL7Bypass        Consent = "l7-bypass"
	ConsentProtected       Consent = "protected"
	ConsentUnshadowed      Consent = "unshadowed"
	ConsentNarrowing       Consent = "narrowing"
	ConsentDenyL7          Consent = "deny-l7"
	ConsentAdopt           Consent = "adopt"
	ConsentOutOfOrder      Consent = "out-of-order"
	ConsentUntested        Consent = "untested"
	ConsentHostnameOverlap Consent = "hostname-overlap"
	// ConsentInconclusive clears only the evaluation family, EVAL-001 to
	// EVAL-004: the "cannot evaluate" results of check. It never clears a
	// trust finding such as VER-001 (M0.05) or WAVE-002 (M0.07), which keep
	// their own rules, nor an environment error such as CLI/operator skew
	// outside N and N-1 (exit 4, design §10). A consented inconclusive finding
	// still exits 3; Cleared lets plan write a plan file anyway, and apply
	// honours the consent recorded in the plan after recomputing the findings.
	ConsentInconclusive Consent = "inconclusive"
)

// PlanConsents lists every value `plan --accept` takes.
var PlanConsents = []Consent{
	ConsentWidening, ConsentL7Bypass, ConsentProtected, ConsentUnshadowed, ConsentNarrowing,
	ConsentDenyL7, ConsentAdopt, ConsentOutOfOrder, ConsentUntested, ConsentHostnameOverlap,
	ConsentInconclusive,
}

// ParseConsents parses a comma-separated --accept value. It rejects empty and
// unknown items and returns the consents sorted and without duplicates.
func ParseConsents(s string) ([]Consent, error) {
	if s == "" {
		return nil, nil
	}
	var out []Consent
	for _, item := range strings.Split(s, ",") {
		c := Consent(strings.TrimSpace(item))
		if c == "" {
			return nil, fmt.Errorf("empty consent in %q", s)
		}
		if !slices.Contains(PlanConsents, c) {
			return nil, fmt.Errorf("unknown consent %q", string(c))
		}
		out = append(out, c)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// FormatConsents returns the --accept form: sorted, without duplicates,
// comma-separated, no spaces. The consents annotation does not use this form:
// it binds each consent to a spec hash (FormatConsentAnnotation).
func FormatConsents(cs []Consent) string {
	sorted := slices.Clone(cs)
	slices.Sort(sorted)
	sorted = slices.Compact(sorted)
	parts := make([]string, len(sorted))
	for i, c := range sorted {
		parts[i] = string(c)
	}
	return strings.Join(parts, ",")
}
