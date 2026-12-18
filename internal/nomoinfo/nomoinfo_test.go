package nomoinfo

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

func sample() *Info {
	return &Info{
		Schema:              Schema,
		UpdatedAt:           time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		OperatorVersion:     "v0.0.1",
		ClusterUID:          "9a02-uid",
		Guard:               Guard{State: GuardGuarded},
		ProtectedNamespaces: []string{"kube-system", "nomothetes-system"},
		Families:            []string{"ciliumNamespaced"},
		Cilium: Cilium{
			Version:   "1.20.5",
			Namespace: "kube-system",
			Config: CiliumConfig{
				EnableNonDefaultDenyPolicies: "true",
				EnablePolicy:                 "default",
				PolicyDefaultLocalCluster:    "true",
			},
		},
		Capabilities: Capabilities{NetworkPolicyAPIPresent: false},
	}
}

func TestConfigMapRoundTrip(t *testing.T) {
	cm, err := sample().ToConfigMap("nomothetes-system")
	if err != nil {
		t.Fatal(err)
	}
	if cm.Name != Name || cm.Namespace != "nomothetes-system" || !strings.Contains(cm.Data[DataKey], `"schema":"nomothetes.io/info/v1"`) {
		t.Fatalf("ConfigMap = %+v", cm)
	}
	got, err := FromConfigMap(cm)
	if err != nil {
		t.Fatal(err)
	}
	if got.Cilium.Version != "1.20.5" || got.Guard.State != GuardGuarded || got.ClusterUID != "9a02-uid" {
		t.Fatalf("round trip = %+v", got)
	}
}

func TestFromConfigMapRejects(t *testing.T) {
	cases := map[string]*corev1.ConfigMap{
		"no key":                     {Data: map[string]string{}},
		"bad json":                   {Data: map[string]string{DataKey: "{"}},
		"no schema":                  {Data: map[string]string{DataKey: `{"operatorVersion":"v0.0.1"}`}},
		"wrong schema":               {Data: map[string]string{DataKey: `{"schema":"other"}`}},
		"unknown field, next schema": {Data: map[string]string{DataKey: `{"schema":"nomothetes.io/info/v2","x":1}`}},
		"known field, wrong type":    {Data: map[string]string{DataKey: `{"schema":"nomothetes.io/info/v1","updatedAt":"yesterday"}`}},
		"trailing data":              {Data: map[string]string{DataKey: `{"schema":"nomothetes.io/info/v1"} {}`}},
	}
	for name, cm := range cases {
		if _, err := FromConfigMap(cm); err == nil {
			t.Errorf("%s: FromConfigMap should fail", name)
		}
	}
}

// Design §10 supports nomo N-1 against operator N. A newer operator adds
// fields (M0.04 adds queryApiExposure, M1 adds recorder state), so an older
// nomo must ignore fields it does not know, at every level, and still read
// the ones it does.
func TestFromConfigMapIgnoresUnknownFields(t *testing.T) {
	raw := `{"schema":"nomothetes.io/info/v1","operatorVersion":"v0.2.0",` +
		`"futureRecorder":{"state":"Running"},"queryApiExposure":"Restricted",` +
		`"cilium":{"version":"1.20.5","futureCiliumField":true,"config":{"enableNonDefaultDenyPolicies":"true","futureKey":"x"}},` +
		`"capabilities":{"visibilityTested":true,"futureFlag":true}}`
	got, err := FromConfigMap(&corev1.ConfigMap{Data: map[string]string{DataKey: raw}})
	if err != nil {
		t.Fatalf("FromConfigMap must ignore unknown fields: %v", err)
	}
	if got.OperatorVersion != "v0.2.0" || got.Cilium.Version != "1.20.5" ||
		!got.Cilium.Config.ShadowSafe() || !got.Capabilities.VisibilityTested {
		t.Fatalf("known fields were not decoded: %+v", got)
	}
}

func TestStale(t *testing.T) {
	i := sample()
	if i.Stale(i.UpdatedAt.Add(MaxAge - time.Second)) {
		t.Fatal("not stale yet")
	}
	if !i.Stale(i.UpdatedAt.Add(MaxAge + time.Second)) {
		t.Fatal("stale after MaxAge")
	}
}

func TestParseBool(t *testing.T) {
	cases := []struct {
		raw        string
		val, known bool
	}{
		{"true", true, true}, {"True", true, true}, {"false", false, true}, {"", false, false}, {"maybe", false, false},
	}
	for _, c := range cases {
		v, k := ParseBool(c.raw)
		if v != c.val || k != c.known {
			t.Errorf("ParseBool(%q) = %v %v", c.raw, v, k)
		}
	}
}

func TestShadowSafe(t *testing.T) {
	i := sample()
	if !i.Cilium.Config.ShadowSafe() {
		t.Fatal("true must be shadow-safe")
	}
	i.Cilium.Config.EnableNonDefaultDenyPolicies = ""
	if i.Cilium.Config.ShadowSafe() {
		t.Fatal("a missing key must not be shadow-safe")
	}
	i.Cilium.Config.EnableNonDefaultDenyPolicies = "false"
	if i.Cilium.Config.ShadowSafe() {
		t.Fatal("false must not be shadow-safe")
	}
}

func TestCiliumMinor(t *testing.T) {
	for v, want := range map[string]int{"1.20.5": 20, "v1.18.17": 18, "1.19.0-rc.1": 19, "unknown": 0, "2.0.0": 0, "": 0} {
		if got := CiliumMinor(v); got != want {
			t.Errorf("CiliumMinor(%q) = %d, want %d", v, got, want)
		}
	}
}

// encoding/json matches keys without regard to case and lets the last of two
// duplicate keys win, so a hidden key could turn ShadowSafe on or change the
// schema a reader checks. FromConfigMap matches keys exactly and rejects
// duplicates; a case variant is an unknown field and is ignored
// (design §16.3 item 8: an unreadable value is unsafe).
func TestFromConfigMapRejectsAmbiguousKeys(t *testing.T) {
	decode := func(raw string) (*Info, error) {
		return FromConfigMap(&corev1.ConfigMap{Data: map[string]string{DataKey: raw}})
	}
	for name, raw := range map[string]string{
		"upper-case schema alone":       `{"SCHEMA":"nomothetes.io/info/v1"}`,
		"case variant overrides schema": `{"schema":"nomothetes.io/info/v2","Schema":"nomothetes.io/info/v1"}`,
		"duplicate schema":              `{"schema":"nomothetes.io/info/v1","schema":"nomothetes.io/info/v1"}`,
		"duplicate nested key": `{"schema":"nomothetes.io/info/v1","cilium":{"config":` +
			`{"enableNonDefaultDenyPolicies":"false","enableNonDefaultDenyPolicies":"true"}}}`,
		"duplicate guard state": `{"schema":"nomothetes.io/info/v1","guard":{"state":"GuardMissing","state":"Guarded"}}`,
	} {
		if _, err := decode(raw); err == nil {
			t.Errorf("%s: FromConfigMap should fail", name)
		}
	}

	// "Schema" next to "schema" is not merged: the exact key wins in either order.
	for _, raw := range []string{
		`{"schema":"nomothetes.io/info/v1","Schema":"other"}`,
		`{"Schema":"other","schema":"nomothetes.io/info/v1"}`,
	} {
		if i, err := decode(raw); err != nil || i.Schema != Schema {
			t.Errorf("%s: FromConfigMap = %+v, %v", raw, i, err)
		}
	}

	// A case-variant key never makes the cluster shadow-safe.
	for name, raw := range map[string]string{
		"false then True variant": `{"schema":"nomothetes.io/info/v1","cilium":{"config":` +
			`{"enableNonDefaultDenyPolicies":"false","EnableNonDefaultDenyPolicies":"true"}}}`,
		"True variant then false": `{"schema":"nomothetes.io/info/v1","cilium":{"config":` +
			`{"EnableNonDefaultDenyPolicies":"true","enableNonDefaultDenyPolicies":"false"}}}`,
		"True variant alone": `{"schema":"nomothetes.io/info/v1","cilium":{"config":` +
			`{"EnableNonDefaultDenyPolicies":"true"}}}`,
		"case-variant section": `{"schema":"nomothetes.io/info/v1","Cilium":{"config":` +
			`{"enableNonDefaultDenyPolicies":"true"}}}`,
	} {
		if i, err := decode(raw); err == nil && i.Cilium.Config.ShadowSafe() {
			t.Errorf("%s: a case-variant key must not make the cluster shadow-safe", name)
		}
	}

	// Strict errors come back as one line behind the ConfigMap name.
	_, err := decode(`{"schema":"nomothetes.io/info/v1","schema":"nomothetes.io/info/v1","operatorVersion":"a","operatorVersion":"b"}`)
	if err == nil || err.Error() != `nomothetes-info: duplicate field "schema"; duplicate field "operatorVersion"` {
		t.Errorf("duplicate fields: err = %v", err)
	}

	// Unknown fields are still ignored (version skew), and trailing data is
	// still an error.
	if i, err := decode(`{"schema":"nomothetes.io/info/v1","futureField":{"x":1}}`); err != nil || i.Schema != Schema {
		t.Errorf("an unknown field must still be accepted: %+v, %v", i, err)
	}
	for _, raw := range []string{`{"schema":"nomothetes.io/info/v1"} {}`, `{"schema":"nomothetes.io/info/v1"}x`} {
		if _, err := decode(raw); err == nil {
			t.Errorf("%s: trailing data must be rejected", raw)
		}
	}
}

// A reader cannot trust a timestamp from the future: an UpdatedAt more than
// MaxAge ahead of the reader's clock is stale, so the freshness window does
// not grow with the operator's clock lead.
func TestStaleFutureUpdatedAt(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	i := sample()
	i.UpdatedAt = now.Add(MaxAge + time.Second)
	if !i.Stale(now) {
		t.Fatal("an UpdatedAt more than MaxAge in the future must be stale")
	}
	i.UpdatedAt = now.Add(time.Second)
	if i.Stale(now) {
		t.Fatal("an UpdatedAt slightly in the future must not be stale")
	}
	i.UpdatedAt = time.Time{}
	if !i.Stale(now) {
		t.Fatal("a zero UpdatedAt must be stale")
	}
}
