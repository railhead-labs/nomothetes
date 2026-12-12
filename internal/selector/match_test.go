package selector

import (
	"slices"
	"testing"
)

func ep(ns, name string, labels ...string) Endpoint {
	return Endpoint{Namespace: ns, Name: name, Identity: 1000, Labels: labels}
}

func sel(matchLabels map[string]any, exprs ...map[string]any) map[string]any {
	m := map[string]any{}
	if matchLabels != nil {
		m["matchLabels"] = matchLabels
	}
	if len(exprs) > 0 {
		list := make([]any, len(exprs))
		for i, e := range exprs {
			list[i] = e
		}
		m["matchExpressions"] = list
	}
	return m
}

func TestMatches(t *testing.T) {
	api := ep("shop", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=shop", "k8s:io.cilium.k8s.policy.cluster=default")
	other := ep("blog", "api-1", "k8s:app=api", "k8s:io.kubernetes.pod.namespace=blog")
	health := ep("kube-system", "cilium-health-node1", "reserved:health")

	cases := []struct {
		name     string
		selector map[string]any
		ns       string
		ep       Endpoint
		want     bool
	}{
		{"CNP matches in its namespace", sel(map[string]any{"app": "api"}), "shop", api, true},
		{"CNP never matches another namespace", sel(map[string]any{"app": "api"}), "shop", other, false},
		{"CNP empty selector matches its namespace", sel(nil), "shop", api, true},
		{"CNP empty selector skips health", sel(nil), "kube-system", health, false},
		{"CCNP empty selector matches everything", sel(nil), "", health, true},
		{"CCNP matches every namespace", sel(map[string]any{"app": "api"}), "", other, true},
		{"k8s source matches k8s label", sel(map[string]any{"k8s:app": "api"}), "shop", api, true},
		{"reserved source does not match k8s label", sel(map[string]any{"reserved:app": "api"}), "shop", api, false},
		{"CNP replaces an exact k8s namespace match", sel(map[string]any{"k8s:io.kubernetes.pod.namespace": "blog"}), "shop", api, true},
		{"CNP keeps an any: namespace match and ANDs it", sel(map[string]any{"io.kubernetes.pod.namespace": "blog"}), "shop", api, false},
		{"NotIn", sel(nil, map[string]any{"key": "app", "operator": "NotIn", "values": []any{"web"}}), "shop", api, true},
		{"DoesNotExist", sel(nil, map[string]any{"key": "app", "operator": "DoesNotExist"}), "shop", api, false},
		{"In plus DoesNotExist never matches", sel(nil,
			map[string]any{"key": "app", "operator": "In", "values": []any{"api"}},
			map[string]any{"key": "app", "operator": "DoesNotExist"}), "", api, false},
	}
	for _, c := range cases {
		got, err := Matches(c.selector, c.ns, Config{}, c.ep)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestMatchesRejectsInvalidSelector(t *testing.T) {
	bad := sel(nil, map[string]any{"key": "app", "operator": "In"})
	if _, err := Matches(bad, "shop", Config{}, ep("shop", "a")); err == nil {
		t.Fatal("an In requirement without values must be an error")
	}
}

func TestExplain(t *testing.T) {
	e := ep("shop", "web-1", "k8s:app=web", "k8s:io.kubernetes.pod.namespace=shop")
	ex, err := Explain(sel(map[string]any{"app": "api"}), "shop", Config{}, e)
	if err != nil {
		t.Fatal(err)
	}
	want := []RequirementResult{
		{Requirement: "any:app In [api]", Met: false},
		{Requirement: "k8s:io.kubernetes.pod.namespace In [shop]", Met: true},
	}
	if ex.Matched || !slices.Equal(ex.Requirements, want) {
		t.Fatalf("Explain = %+v, want Matched=false and %+v", ex, want)
	}
	ex, err = Explain(sel(nil), "", Config{}, e)
	if err != nil || !ex.Matched || len(ex.Requirements) != 0 || ex.Requirements == nil {
		t.Fatalf("CCNP {} = %+v, %v; want matched with an empty, non-nil list", ex, err)
	}
}

func TestPeerSelectorScoping(t *testing.T) {
	local := Config{ClusterName: "c1", PolicyDefaultLocalCluster: true}
	cases := []struct {
		name        string
		raw         map[string]any
		ns          string
		cfg         Config
		matchesInit bool
		want        []string
	}{
		{"CNP peer gets the policy namespace", sel(map[string]any{"app": "web"}), "shop", Config{}, false,
			[]string{"any:app In [web]", "k8s:io.kubernetes.pod.namespace In [shop]"}},
		{"CNP peer with an explicit namespace keeps it", sel(map[string]any{"io.kubernetes.pod.namespace": "kube-system"}), "shop", Config{}, false,
			[]string{"any:io.kubernetes.pod.namespace In [kube-system]"}},
		{"CNP peer on namespace labels gets no namespace", sel(map[string]any{"io.cilium.k8s.namespace.labels.team": "a"}), "shop", Config{}, false,
			[]string{"any:io.cilium.k8s.namespace.labels.team In [a]"}},
		{"CCNP peer must have a namespace", sel(map[string]any{"app": "web"}), "", Config{}, false,
			[]string{"any:app In [web]", "k8s:io.kubernetes.pod.namespace Exists"}},
		{"CCNP peer of an init subject gets no namespace", sel(map[string]any{"app": "web"}), "", Config{}, true,
			[]string{"any:app In [web]"}},
		{"reserved peer is used as written", sel(map[string]any{"reserved:host": ""}), "shop", local, false,
			[]string{"reserved:host In []"}},
		{"local cluster is added", sel(map[string]any{"app": "web"}), "shop", local, false,
			[]string{"any:app In [web]", "k8s:io.cilium.k8s.policy.cluster In [c1]", "k8s:io.kubernetes.pod.namespace In [shop]"}},
		{"explicit k8s: cluster key stops the local cluster", sel(map[string]any{"app": "web", "k8s:io.cilium.k8s.policy.cluster": "c2"}), "shop", local, false,
			[]string{"any:app In [web]", "k8s:io.cilium.k8s.policy.cluster In [c2]", "k8s:io.kubernetes.pod.namespace In [shop]"}},
		{"explicit any: cluster key stops the local cluster", sel(map[string]any{"app": "web", "io.cilium.k8s.policy.cluster": "c2"}), "shop", local, false,
			[]string{"any:app In [web]", "any:io.cilium.k8s.policy.cluster In [c2]", "k8s:io.kubernetes.pod.namespace In [shop]"}},
		{"CNP peer on k8s: namespace labels gets no namespace", sel(map[string]any{"k8s:io.cilium.k8s.namespace.labels.team": "a"}), "shop", Config{}, false,
			[]string{"k8s:io.cilium.k8s.namespace.labels.team In [a]"}},
		{"namespace key in matchExpressions keeps it", sel(nil, map[string]any{"key": "io.kubernetes.pod.namespace", "operator": "In", "values": []any{"kube-system"}}), "shop", Config{}, false,
			[]string{"any:io.kubernetes.pod.namespace In [kube-system]"}},
		{"k8s: namespace key in matchExpressions keeps it", sel(nil, map[string]any{"key": "k8s:io.kubernetes.pod.namespace", "operator": "In", "values": []any{"kube-system"}}), "shop", Config{}, false,
			[]string{"k8s:io.kubernetes.pod.namespace In [kube-system]"}},
		{"reserved key in matchExpressions is used as written", sel(nil, map[string]any{"key": "reserved:host", "operator": "Exists"}), "shop", local, false,
			[]string{"reserved:host Exists"}},
	}
	for _, c := range cases {
		es, err := peerSelector(c.raw, c.ns, c.cfg, c.matchesInit)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := reqStrings(es); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got  %q\n want %q", c.name, got, c.want)
		}
	}
}

func TestNetworkPolicySubject(t *testing.T) {
	es, err := networkPolicySubject(sel(map[string]any{"app": "api", "io.kubernetes.pod.namespace": "other"}), "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"k8s:app In [api]", "k8s:io.kubernetes.pod.namespace In [shop]"}
	if got := reqStrings(es); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
