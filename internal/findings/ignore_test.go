package findings

import (
	"strings"
	"testing"
	"time"
)

const ignoreYAML = `
ignore:
- code: CNP-005
  target: shop/api-ingress
  reason: egress to the payment provider, reviewed in PR 123
  expires: "2027-03-01"
- code: REV-001
  target: nomothetes/dev-us/shop/ciliumnetworkpolicy-old.yaml
  reason: planned removal
  expires: "2026-12-31"
`

func TestParseIgnore(t *testing.T) {
	f, err := ParseIgnore([]byte(ignoreYAML))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Entries) != 2 || f.Entries[0].Code != CNP005 {
		t.Fatalf("entries = %+v", f.Entries)
	}
}

func TestParseIgnoreRejects(t *testing.T) {
	cases := map[string]string{
		"blocking code": "ignore:\n- {code: CNP-002, target: a/b, reason: r, expires: \"2027-01-01\"}\n",
		"inconclusive":  "ignore:\n- {code: EVAL-001, target: a/b, reason: r, expires: \"2027-01-01\"}\n",
		"unknown code":  "ignore:\n- {code: XX-001, target: a/b, reason: r, expires: \"2027-01-01\"}\n",
		"no reason":     "ignore:\n- {code: CNP-005, target: a/b, expires: \"2027-01-01\"}\n",
		"no target":     "ignore:\n- {code: CNP-005, reason: r, expires: \"2027-01-01\"}\n",
		"bad date":      "ignore:\n- {code: CNP-005, target: a/b, reason: r, expires: \"next week\"}\n",
		"no expiry":     "ignore:\n- {code: CNP-005, target: a/b, reason: r}\n",
		"unknown field": "ignore:\n- {code: CNP-005, target: a/b, reason: r, expires: \"2027-01-01\", owner: me}\n",
	}
	for name, doc := range cases {
		if _, err := ParseIgnore([]byte(doc)); err == nil {
			t.Errorf("%s: ParseIgnore should fail", name)
		}
	}
}

func TestIgnoreApply(t *testing.T) {
	f, err := ParseIgnore([]byte(ignoreYAML))
	if err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		New(CNP005, Observed{Namespace: "shop", Name: "api-ingress", File: "x.yaml"}),
		New(CNP005, Observed{Namespace: "shop", Name: "other"}),
		New(REV001, Observed{File: "nomothetes/dev-us/shop/ciliumnetworkpolicy-old.yaml"}),
	}
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	kept, ignored := f.Apply(fs, now)
	if len(kept) != 1 || kept[0].Observed.Name != "other" {
		t.Fatalf("kept = %+v", kept)
	}
	if len(ignored) != 2 {
		t.Fatalf("ignored = %+v", ignored)
	}

	later := time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)
	kept, _ = f.Apply(fs, later)
	if len(kept) != 2 {
		t.Fatalf("the REV-001 entry expired on 2026-12-31; kept = %+v", kept)
	}
}

func TestIgnoreApplyNeverHidesBlocking(t *testing.T) {
	f := &IgnoreFile{Entries: []IgnoreEntry{{Code: CNP002, Target: "a/b", Reason: "r", Expires: "2099-01-01"}}}
	kept, _ := f.Apply([]Finding{New(CNP002, Observed{Namespace: "a", Name: "b"})}, time.Now())
	if len(kept) != 1 {
		t.Fatal("a blocking finding must never be ignored, even if an entry was built by hand")
	}
}

func TestNilIgnoreFileKeepsAll(t *testing.T) {
	var f *IgnoreFile
	kept, ignored := f.Apply([]Finding{New(CNP005, Observed{})}, time.Now())
	if len(kept) != 1 || len(ignored) != 0 {
		t.Fatal("a nil IgnoreFile must keep every finding")
	}
	if !strings.HasSuffix(IgnorePath, "ignore.yaml") {
		t.Fatal("IgnorePath changed")
	}
}
