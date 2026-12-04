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
