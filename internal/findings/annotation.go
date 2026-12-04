package findings

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// The policy.nomothetes.io/consents annotation (v1alpha1.AnnotationConsents)
// binds every consent to the content it approves (design §16.3 items 3 and
// 4). Its value is a comma-separated list of entries
//
//	<consent>@sha256:<64 lowercase hex>
//
// for example "deny-l7@sha256:9f86...,narrowing@sha256:9f86...". The hash is
// render.DesiredSpecHash of the ManagedPolicy spec the consent approves:
// spec.resource and spec.candidate together. Only verify takes consents from
// the annotation, and it honours an entry only while its hash equals
// render.DesiredSpecHash of the changed spec, so a later change to the
// resource or the candidate leaves the entry in place but inert. The
// operator copies the matching entries to status.appliedBy.consents as a
// record. plan and apply take consents only from --accept, which the human
// types, never from this annotation; apply writes it as a record, the plan's
// consents bound to the spec it writes, and replaces any existing value. The
// value has no spaces, quotes or YAML indicators: it is a plain YAML scalar
// and a valid annotation value.

var consentHashRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// BoundConsent is one entry of the consents annotation.
type BoundConsent struct {
	Consent Consent
	// Hash is render.DesiredSpecHash of the spec the consent approves:
	// "sha256:<64 lowercase hex>".
	Hash string
}

// String returns the entry as the annotation holds it: "<consent>@<hash>".
func (b BoundConsent) String() string { return string(b.Consent) + "@" + b.Hash }

// BindConsents binds every consent in cs to hash, the render.DesiredSpecHash
// of the spec they approve. It returns the entries sorted and without
// duplicates. It fails on an unknown consent or on a hash that is not
// "sha256:<64 lowercase hex>".
func BindConsents(cs []Consent, hash string) ([]BoundConsent, error) {
	if !consentHashRE.MatchString(hash) {
		return nil, fmt.Errorf("consent hash %q is not sha256:<64 lowercase hex>", hash)
	}
	out := make([]BoundConsent, 0, len(cs))
	for _, c := range cs {
		if !slices.Contains(PlanConsents, c) {
			return nil, fmt.Errorf("unknown consent %q", string(c))
		}
		out = append(out, BoundConsent{Consent: c, Hash: hash})
	}
	return sortBound(out), nil
}

// FormatConsentAnnotation returns the consents annotation value for bs: the
// entries' String forms, sorted by consent and then hash, without
// duplicates, joined by commas, with no spaces. No entries give "".
func FormatConsentAnnotation(bs []BoundConsent) string {
	sorted := sortBound(slices.Clone(bs))
	parts := make([]string, len(sorted))
	for i, b := range sorted {
		parts[i] = b.String()
	}
	return strings.Join(parts, ",")
}

// ParseConsentAnnotation parses a consents annotation value and returns the
// entries sorted by consent and then hash, without duplicates; "" gives nil.
// Entries may come in any order and may name different hashes: an entry kept
// from an earlier change is valid but no longer matches (see ConsentsFor).
// It rejects whitespace anywhere, an empty entry, an unknown consent, a
// malformed hash and the unbound form ("widening" without "@sha256:..."), so
// lint reports a hand-written mistake instead of ignoring it.
func ParseConsentAnnotation(s string) ([]BoundConsent, error) {
	if s == "" {
		return nil, nil
	}
	if strings.ContainsFunc(s, unicode.IsSpace) {
		return nil, errors.New("the consents annotation must not contain whitespace")
	}
	var out []BoundConsent
	for _, item := range strings.Split(s, ",") {
		if item == "" {
			return nil, errors.New("the consents annotation has an empty entry")
		}
		name, hash, ok := strings.Cut(item, "@")
		if !ok {
			return nil, fmt.Errorf("consent %q is not bound to a spec hash; write <consent>@sha256:<hash>", item)
		}
		c := Consent(name)
		if !slices.Contains(PlanConsents, c) {
			return nil, fmt.Errorf("unknown consent %q", name)
		}
		if !consentHashRE.MatchString(hash) {
			return nil, fmt.Errorf("consent %q: hash %q is not sha256:<64 lowercase hex>", name, hash)
		}
		out = append(out, BoundConsent{Consent: c, Hash: hash})
	}
	return sortBound(out), nil
}

// ConsentsFor returns the consents in bs that are bound to hash, sorted and
// without duplicates, or nil when none is. hash is render.DesiredSpecHash of
// the spec in question: the changed spec for verify, the live spec for the
// operator's status.appliedBy.consents. plan and apply do not call it on a
// policy file's annotation: they take consents only from --accept. Entries
// bound to any other hash are not honoured, and an empty hash matches
// nothing.
func ConsentsFor(bs []BoundConsent, hash string) []Consent {
	var out []Consent
	for _, b := range bs {
		if hash != "" && b.Hash == hash {
			out = append(out, b.Consent)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func sortBound(bs []BoundConsent) []BoundConsent {
	slices.SortFunc(bs, func(a, b BoundConsent) int {
		return cmp.Or(cmp.Compare(a.Consent, b.Consent), cmp.Compare(a.Hash, b.Hash))
	})
	return slices.Compact(bs)
}
