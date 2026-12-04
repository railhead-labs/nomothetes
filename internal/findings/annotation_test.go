package findings

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/exitcode"
)

// Three spec hashes in the form render.DesiredSpecHash returns.
var (
	hashA = "sha256:" + strings.Repeat("a1", 32)
	hashB = "sha256:" + strings.Repeat("b2", 32)
	hashC = "sha256:" + strings.Repeat("c3", 32)
)

func TestConsentAnnotationRoundTrip(t *testing.T) {
	bs, err := BindConsents([]Consent{ConsentNarrowing, ConsentDenyL7, ConsentNarrowing}, hashA)
	if err != nil {
		t.Fatal(err)
	}
	value := FormatConsentAnnotation(bs)
	if want := "deny-l7@" + hashA + ",narrowing@" + hashA; value != want {
		t.Fatalf("FormatConsentAnnotation = %q, want %q", value, want)
	}
	back, err := ParseConsentAnnotation(value)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(back, bs) || FormatConsentAnnotation(back) != value {
		t.Fatalf("round trip = %v, want %v", back, bs)
	}

	all, err := BindConsents(PlanConsents, hashB)
	if err != nil {
		t.Fatal(err)
	}
	back, err = ParseConsentAnnotation(FormatConsentAnnotation(all))
	if err != nil || !slices.Equal(back, all) || len(back) != len(PlanConsents) {
		t.Fatalf("every plan consent must round-trip: %v, %v", back, err)
	}
	if !regexp.MustCompile(`^[a-z][a-z0-9:@,-]*$`).MatchString(FormatConsentAnnotation(all)) {
		t.Fatal("the value must stay a plain YAML scalar: lowercase letters, digits, ':', '@', ',' and '-' only")
	}
}

func TestParseConsentAnnotationSortsAndKeepsOtherHashes(t *testing.T) {
	got, err := ParseConsentAnnotation("narrowing@" + hashB + ",deny-l7@" + hashA + ",narrowing@" + hashB + ",narrowing@" + hashA)
	if err != nil {
		t.Fatal(err)
	}
	want := []BoundConsent{{ConsentDenyL7, hashA}, {ConsentNarrowing, hashA}, {ConsentNarrowing, hashB}}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseConsentAnnotation = %v, want %v", got, want)
	}
	if got, err := ParseConsentAnnotation(""); err != nil || got != nil {
		t.Fatalf("empty = %v, %v", got, err)
	}
	if FormatConsentAnnotation(nil) != "" {
		t.Fatal("no entries must format as the empty string")
	}
}

func TestConsentsForHonoursOnlyTheMatchingHash(t *testing.T) {
	bs, err := ParseConsentAnnotation("deny-l7@" + hashA + ",narrowing@" + hashA + ",widening@" + hashB)
	if err != nil {
		t.Fatal(err)
	}
	if got := ConsentsFor(bs, hashA); !slices.Equal(got, []Consent{ConsentDenyL7, ConsentNarrowing}) {
		t.Fatalf("ConsentsFor(A) = %v", got)
	}
	if got := ConsentsFor(bs, hashB); !slices.Equal(got, []Consent{ConsentWidening}) {
		t.Fatalf("ConsentsFor(B) = %v", got)
	}
	// The spec changed after the consents were given, so its hash is now C:
	// nothing is honoured, although every entry is still in the annotation.
	for _, h := range []string{hashC, ""} {
		if got := ConsentsFor(bs, h); got != nil {
			t.Fatalf("ConsentsFor(%q) = %v, want nil", h, got)
		}
	}
	change := []Finding{New(CLS002, Observed{}), New(CLS003, Observed{})}
	if got := ExitCode(ApplyConsents(change, ConsentsFor(bs, hashA)), FailOnBlocking); got != exitcode.Pass {
		t.Fatalf("matching hash: exit %d, want 0", got)
	}
	if got := ExitCode(ApplyConsents(change, ConsentsFor(bs, hashC)), FailOnBlocking); got != exitcode.Blocking {
		t.Fatalf("changed spec: exit %d, want 1", got)
	}
}

func TestParseConsentAnnotationRejects(t *testing.T) {
	upper := "sha256:" + strings.Repeat("A1", 32)
	for _, bad := range []string{
		"widening",          // the old unbound form
		"deny-l7,narrowing", // the --accept form
		"widening@",
		"@" + hashA,
		"widening@" + hashA[:40],
		"widening@" + upper,
		"widening@" + strings.TrimPrefix(hashA, "sha256:"),
		"widening@md5:0123",
		"widening@" + hashA + "@" + hashA,
		"drops@" + hashA,
		"WIDENING@" + hashA,
		"widening@" + hashA + ",",
		",widening@" + hashA,
		"widening@" + hashA + ", narrowing@" + hashA,
		" widening@" + hashA,
		"widening@" + hashA + "\n",
		"widening@" + hashA + "\U0000202E",
	} {
		if _, err := ParseConsentAnnotation(bad); err == nil {
			t.Errorf("ParseConsentAnnotation(%q) should fail", bad)
		}
	}
}

func TestBindConsentsRejects(t *testing.T) {
	for _, h := range []string{"", "sha256:abc", strings.TrimPrefix(hashA, "sha256:"), hashA + "0"} {
		if _, err := BindConsents([]Consent{ConsentWidening}, h); err == nil {
			t.Errorf("BindConsents with hash %q should fail", h)
		}
	}
	if _, err := BindConsents([]Consent{"drops"}, hashA); err == nil {
		t.Error("BindConsents with an unknown consent should fail")
	}
	if bs, err := BindConsents(nil, hashA); err != nil || len(bs) != 0 || FormatConsentAnnotation(bs) != "" {
		t.Errorf("no consents = %v, %v", bs, err)
	}
}
