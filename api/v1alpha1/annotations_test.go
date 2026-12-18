package v1alpha1

import (
	"strings"
	"testing"
)

const testHash = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestAdoptRefRoundTrip(t *testing.T) {
	in := AdoptRef{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy", Namespace: "shop", Name: "api", UID: "6f1c2a7e-0000-4000-8000-000000000001"}
	s, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	out, err := ParseAdoptRef(s)
	if err != nil {
		t.Fatalf("ParseAdoptRef(%s): %v", s, err)
	}
	if out != in {
		t.Fatalf("round trip = %+v, want %+v", out, in)
	}
}

func TestParseAdoptRefRejects(t *testing.T) {
	const good = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","name":"api","uid":"u"}`
	for _, bad := range []string{
		``,
		`not json`,
		`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","name":"api"}`,
		`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","name":"api","uid":"u","extra":1}`,
		`{"apiVersion":"cilium.io/v2","kind":"","name":"api","uid":"u"}`,
		good + `}`,
		good + `]`,
		good + ` x`,
		good + `{}`,
		strings.Replace(good, `"name":"api"`, `"name":"api","NAME":"db"`, 1),
		strings.Replace(good, `"name":"api"`, `"name":"api","name":"db"`, 1),
	} {
		if _, err := ParseAdoptRef(bad); err == nil {
			t.Errorf("ParseAdoptRef(%q) should fail", bad)
		}
	}
	if _, err := ParseAdoptRef(good + " \n"); err != nil {
		t.Errorf("trailing whitespace must be accepted: %v", err)
	}
}

func TestPromotionRecordRoundTrip(t *testing.T) {
	in := PromotionRecord{
		Labels: []string{"FirstPolicy"}, MP: "uid-1", Generation: 4, Cluster: "uid-2",
		ContentHash: testHash, EvidenceDigest: testHash, StoreHead: testHash,
		Consents: []string{}, By: "alice",
	}
	s, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, `{"labels":["FirstPolicy"],"mp":"uid-1","generation":4,`) {
		t.Fatalf("unexpected field order: %s", s)
	}
	out, err := ParsePromotionRecord(s)
	if err != nil {
		t.Fatal(err)
	}
	if out.ContentHash != in.ContentHash || out.By != "alice" || out.Generation != 4 {
		t.Fatalf("round trip = %+v", out)
	}
}

func TestParsePromotionRecordRejects(t *testing.T) {
	good := PromotionRecord{MP: "u", Generation: 1, Cluster: "c", ContentHash: testHash, EvidenceDigest: testHash, StoreHead: testHash, By: "a"}
	bad := []func(*PromotionRecord){
		func(r *PromotionRecord) { r.MP = "" },
		func(r *PromotionRecord) { r.Cluster = "" },
		func(r *PromotionRecord) { r.ContentHash = "md5:abc" },
		func(r *PromotionRecord) { r.By = "" },
		func(r *PromotionRecord) { r.Generation = 0 },
	}
	for i, mutate := range bad {
		r := good
		mutate(&r)
		s, err := r.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePromotionRecord(s); err == nil {
			t.Errorf("case %d: ParsePromotionRecord should fail for %s", i, s)
		}
	}
	if _, err := ParsePromotionRecord(`{"mp":"u","unknown":true}`); err == nil {
		t.Error("unknown fields must be rejected")
	}
}

func TestIsSHA256Ref(t *testing.T) {
	if !IsSHA256Ref(testHash) {
		t.Error("valid hash rejected")
	}
	for _, bad := range []string{"", "sha256:", "sha256:ABCDEF", testHash + "0", strings.TrimPrefix(testHash, "sha256:")} {
		if IsSHA256Ref(bad) {
			t.Errorf("IsSHA256Ref(%q) should be false", bad)
		}
	}
}
