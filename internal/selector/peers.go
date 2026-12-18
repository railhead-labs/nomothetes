package selector

import "strconv"

// peerSet is the set of peers an allow rule selects, resolved against the
// CiliumEndpoints. Peers outside that set (world, nodes, CIDRs, FQDNs,
// reserved identities) cannot be told apart, so they share one flag and
// always overlap each other. That keeps l7-bypass conservative.
type peerSet struct {
	all      bool // every peer
	external bool // some peers outside the CiliumEndpoint set
	// explicitExternal is true when a non-endpoint peer field sets external:
	// an entity other than all, health, init and none, or CIDR, CIDR-set,
	// FQDN, node or group peers. It stays false when external comes only
	// from an endpoint selector that may also match identities without a
	// CiliumEndpoint (a reserved: key, or a selector that matches an empty
	// label set). The DNS check counts only these peers as reaching a
	// resolver outside the CiliumEndpoint set (dnsAllowed); l7-bypass uses
	// external.
	explicitExternal bool
	eps              []bool // eps[i]: endpoint i is a peer
}

// resolve resolves p against eps. Entity semantics follow Cilium's
// EntitySelectorMapping: cluster covers every local endpoint plus the host,
// remote nodes and the API server; health and init are reserved identities
// that have CiliumEndpoints.
func (p peers) resolve(eps []endpoint) peerSet {
	s := peerSet{all: p.all, external: p.external, explicitExternal: p.external, eps: make([]bool, len(eps))}
	for _, sel := range p.selectors {
		reqs := sel.requirements()
		// Reserved identities such as host or world have no CiliumEndpoint.
		// A selector that matches an empty label set (only NotIn and
		// DoesNotExist requirements after scoping, or none at all) also
		// selects them, and CIDR and FQDN identities: Cilium's selector cache
		// tests such a selector against every identity.
		if sel.hasKeyPrefix(prefixReserved) || matchAll(reqs, nil) {
			s.external = true
		}
		for i, e := range eps {
			if matchAll(reqs, e.labels) {
				s.eps[i] = true
			}
		}
	}
	for _, ent := range p.entities {
		switch ent {
		case "all":
			s.all = true
		case "cluster", "cluster-mesh":
			s.external, s.explicitExternal = true, true
			for i := range s.eps {
				s.eps[i] = true
			}
		case "health", "init":
			key := label{source: sourceReserved, key: ent}
			for i, e := range eps {
				if _, ok := lookup(e.labels, key); ok {
					s.eps[i] = true
				}
			}
		case "none":
		default: // world, world-ipv4, world-ipv6, host, remote-node, kube-apiserver, ingress, unmanaged
			s.external, s.explicitExternal = true, true
		}
	}
	return s
}

func (s peerSet) empty() bool {
	if s.all || s.external {
		return false
	}
	for _, b := range s.eps {
		if b {
			return false
		}
	}
	return true
}

// overlaps reports whether s and o may share a peer identity.
func (s peerSet) overlaps(o peerSet) bool {
	switch {
	case s.empty() || o.empty():
		return false
	case s.all || o.all, s.external && o.external:
		return true
	}
	for i := range s.eps {
		if s.eps[i] && o.eps[i] {
			return true
		}
	}
	return false
}

// everyPort stands for every port and protocol: an L3-only allow, or a
// toPorts entry without ports.
var everyPort = portProto{protocol: "ANY"}

// portRange returns the numeric range of p. ok is false for a named port,
// which check cannot resolve without the pods' specs.
func (p portProto) portRange() (lo, hi int, ok bool) {
	if p.port == "" || p.port == "0" {
		return 0, 65535, true
	}
	n, err := strconv.Atoi(p.port)
	if err != nil {
		return 0, 0, false
	}
	hi = n
	if int(p.endPort) > n {
		hi = int(p.endPort)
	}
	return n, hi, true
}

func protocolsOverlap(a, b string) bool { return a == "ANY" || b == "ANY" || a == b }

// overlaps reports whether p and q may cover the same port. A named port
// overlaps every port.
func (p portProto) overlaps(q portProto) bool {
	if !protocolsOverlap(p.protocol, q.protocol) {
		return false
	}
	plo, phi, pok := p.portRange()
	qlo, qhi, qok := q.portRange()
	if !pok || !qok {
		return true
	}
	return plo <= qhi && qlo <= phi
}
