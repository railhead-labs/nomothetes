package selector

import "testing"

func TestParseLabel(t *testing.T) {
	cases := []struct {
		in   string
		want label
	}{
		{"k8s:app=api", label{"k8s", "app", "api"}},
		{"reserved:init", label{"reserved", "init", ""}},
		{"k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name=shop", label{"k8s", "io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name", "shop"}},
		{"app=api", label{"unspec", "app", "api"}},
		{"k8s:empty=", label{"k8s", "empty", ""}},
	}
	for _, c := range cases {
		if got := parseLabel(c.in); got != c.want {
			t.Errorf("parseLabel(%q) = %+v, want %+v", c.in, got, c.want)
		}
	}
}

func TestNormaliseKeyAndKeyLabel(t *testing.T) {
	cases := []struct {
		key, defaultSource, normalised string
		lookupAs                       label
	}{
		{"app", "any", "any:app", label{"any", "app", ""}},
		{"app", "k8s", "k8s:app", label{"k8s", "app", ""}},
		{"k8s:app", "any", "k8s:app", label{"k8s", "app", ""}},
		{"reserved:host", "any", "reserved:host", label{"reserved", "host", ""}},
		{"unspec:app", "k8s", "unspec:app", label{"any", "app", ""}},
		{"app.kubernetes.io/name", "any", "any:app.kubernetes.io/name", label{"any", "app.kubernetes.io/name", ""}},
	}
	for _, c := range cases {
		n := normaliseKey(c.key, c.defaultSource)
		if n != c.normalised {
			t.Errorf("normaliseKey(%q, %q) = %q, want %q", c.key, c.defaultSource, n, c.normalised)
		}
		if got := keyLabel(n); got != c.lookupAs {
			t.Errorf("keyLabel(%q) = %+v, want %+v", n, got, c.lookupAs)
		}
	}
}

func TestLookup(t *testing.T) {
	ls := parseLabels([]string{"k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop", "reserved:init"})
	cases := []struct {
		key       label
		wantValue string
		wantFound bool
	}{
		{label{source: "any", key: "app"}, "api", true},
		{label{source: "k8s", key: "app"}, "api", true},
		{label{source: "reserved", key: "app"}, "", false},
		{label{source: "any", key: "init"}, "", true},
		{label{source: "k8s", key: "init"}, "", false},
		{label{source: "any", key: "missing"}, "", false},
	}
	for _, c := range cases {
		v, ok := lookup(ls, c.key)
		if v != c.wantValue || ok != c.wantFound {
			t.Errorf("lookup(%+v) = %q, %v; want %q, %v", c.key, v, ok, c.wantValue, c.wantFound)
		}
	}
}

// A key with source "any" that meets the same key under two sources gets the
// first label in order, whatever its source (Cilium's LabelArray.LookupLabel).
func TestLookupAnyReturnsTheFirstMatch(t *testing.T) {
	cases := []struct {
		labels []string
		want   string
	}{
		{[]string{"container:app=web", "k8s:app=api"}, "web"},
		{[]string{"k8s:app=api", "unspec:app=web"}, "api"},
	}
	for _, c := range cases {
		v, ok := lookup(parseLabels(c.labels), label{source: sourceAny, key: "app"})
		if !ok || v != c.want {
			t.Errorf("lookup(any:app) in %q = %q, %v; want %q, true", c.labels, v, ok, c.want)
		}
	}
}
