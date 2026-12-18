package selector

import "testing"

func TestPeersResolve(t *testing.T) {
	eps := parseEndpoints([]Endpoint{epAPI, epWeb, epBlog, epInit, epHealth})
	web, err := peerSelector(sel(map[string]any{"app": "web"}), "shop", Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	host, err := peerSelector(sel(map[string]any{"reserved:host": ""}), "shop", Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	// A namespace key stops scoping, so this selector matches an empty label
	// set, and with it world, CIDR, FQDN and the other reserved identities.
	notKubeSystem, err := peerSelector(sel(nil, map[string]any{
		"key": "io.kubernetes.pod.namespace", "operator": "NotIn", "values": []any{"kube-system"},
	}), "shop", Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	// A CCNP whose subject selects reserved:init gets no namespace requirement.
	initAny, err := peerSelector(sel(nil), "", Config{}, true)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name     string
		p        peers
		all      bool
		external bool
		eps      string // one character per endpoint: x = peer
	}{
		{"selector", peers{selectors: []endpointSelector{web}}, false, false, ".x..."},
		{"reserved selector is external", peers{selectors: []endpointSelector{host}}, false, true, "....."},
		{"NotIn-only selector is external", peers{selectors: []endpointSelector{notKubeSystem}}, false, true, "xxxxx"},
		{"unscoped empty selector is external", peers{selectors: []endpointSelector{initAny}}, false, true, "xxxxx"},
		{"entity all", peers{entities: []string{"all"}}, true, false, "....."},
		{"entity cluster", peers{entities: []string{"cluster"}}, false, true, "xxxxx"},
		{"entity health", peers{entities: []string{"health"}}, false, false, "....x"},
		{"entity init", peers{entities: []string{"init"}}, false, false, "...x."},
		{"entity world", peers{entities: []string{"world"}}, false, true, "....."},
		{"entity none", peers{entities: []string{"none"}}, false, false, "....."},
	}
	for _, c := range cases {
		s := c.p.resolve(eps)
		got := ""
		for _, b := range s.eps {
			if b {
				got += "x"
			} else {
				got += "."
			}
		}
		if s.all != c.all || s.external != c.external || got != c.eps {
			t.Errorf("%s: all=%v external=%v eps=%s", c.name, s.all, s.external, got)
		}
	}
}

func TestPeerSetOverlaps(t *testing.T) {
	a := peerSet{eps: []bool{true, false}}
	b := peerSet{eps: []bool{false, true}}
	ext := peerSet{external: true, eps: []bool{false, false}}
	all := peerSet{all: true, eps: []bool{false, false}}
	none := peerSet{eps: []bool{false, false}}
	cases := []struct {
		name string
		x, y peerSet
		want bool
	}{
		{"disjoint endpoints", a, b, false},
		{"same endpoint", a, a, true},
		{"all overlaps anything non-empty", all, b, true},
		{"external overlaps external", ext, ext, true},
		{"external does not overlap endpoints", ext, a, false},
		{"empty overlaps nothing", none, all, false},
	}
	for _, c := range cases {
		if got := c.x.overlaps(c.y); got != c.want {
			t.Errorf("%s: overlaps = %v", c.name, got)
		}
	}
}

func TestPortOverlaps(t *testing.T) {
	cases := []struct {
		name string
		a, b portProto
		want bool
	}{
		{"same port", portProto{port: "80", protocol: "TCP"}, portProto{port: "80", protocol: "TCP"}, true},
		{"other port", portProto{port: "80", protocol: "TCP"}, portProto{port: "81", protocol: "TCP"}, false},
		{"other protocol", portProto{port: "53", protocol: "UDP"}, portProto{port: "53", protocol: "TCP"}, false},
		{"ANY protocol", portProto{port: "53", protocol: "ANY"}, portProto{port: "53", protocol: "TCP"}, true},
		{"range covers", portProto{port: "8000", endPort: 8100, protocol: "TCP"}, portProto{port: "8080", protocol: "TCP"}, true},
		{"every port", everyPort, portProto{port: "443", protocol: "TCP"}, true},
		{"named port is unknown, so it overlaps", portProto{port: "http", protocol: "TCP"}, portProto{port: "9999", protocol: "TCP"}, true},
	}
	for _, c := range cases {
		if got := c.a.overlaps(c.b); got != c.want {
			t.Errorf("%s: overlaps = %v", c.name, got)
		}
	}
}

// explicitExternal records external peers named by a non-endpoint field. A
// selector that may also match identities without a CiliumEndpoint sets
// external only; the DNS check does not count it (dnsAllowed).
func TestPeersResolveExplicitExternal(t *testing.T) {
	eps := parseEndpoints([]Endpoint{epAPI, epWeb})
	host, err := peerSelector(sel(map[string]any{"reserved:host": ""}), "shop", Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	notKubeSystem, err := peerSelector(sel(nil, map[string]any{
		"key": "io.kubernetes.pod.namespace", "operator": "NotIn", "values": []any{"kube-system"},
	}), "shop", Config{}, false)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name               string
		p                  peers
		external, explicit bool
	}{
		{"reserved selector", peers{selectors: []endpointSelector{host}}, true, false},
		{"NotIn-only selector", peers{selectors: []endpointSelector{notKubeSystem}}, true, false},
		{"CIDR, FQDN, node or group field", peers{external: true}, true, true},
		{"entity world", peers{entities: []string{"world"}}, true, true},
		{"entity host", peers{entities: []string{"host"}}, true, true},
		{"entity cluster", peers{entities: []string{"cluster"}}, true, true},
		{"entity health", peers{entities: []string{"health"}}, false, false},
		{"selector and entity world", peers{selectors: []endpointSelector{notKubeSystem}, entities: []string{"world"}}, true, true},
	}
	for _, c := range cases {
		s := c.p.resolve(eps)
		if s.external != c.external || s.explicitExternal != c.explicit {
			t.Errorf("%s: external=%v explicitExternal=%v, want %v and %v", c.name, s.external, s.explicitExternal, c.external, c.explicit)
		}
	}
}
