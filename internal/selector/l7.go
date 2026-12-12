package selector

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// number returns the port of p for reports: the first port of a range, or 0
// for every port or a named port.
func (p portProto) number() int32 {
	lo, _, ok := p.portRange()
	if !ok || p.port == "" || p.port == "0" {
		return 0
	}
	return int32(lo)
}

// bypassPorts returns the ports on which a candidate allow switches L7 off:
// every port for an L3-only allow, and the ports of L4-only and DNS "*" entries.
func bypassPorts(a *allowRule) []portProto {
	if a.l3Only {
		return []portProto{everyPort}
	}
	var out []portProto
	for _, pr := range a.ports {
		if pr.l7 == l7None || pr.l7 == l7DNSAll {
			out = append(out, portsOf(pr)...)
		}
	}
	return out
}

// portKey is a reported port and protocol.
type portKey struct {
	port  int32
	proto string
}

// bypassed returns the ports where candidate allow ac overlaps an L7 filter of
// enforcing allow ae. It reports the filter's port and protocol, or the
// candidate's where the filter's is "every" (0) or ANY.
func bypassed(ac, ae *allowRule) []portKey {
	var out []portKey
	for _, pr := range ae.ports {
		if pr.l7 != l7Filter {
			continue
		}
		for _, pe := range portsOf(pr) {
			for _, pc := range bypassPorts(ac) {
				if !pc.overlaps(pe) {
					continue
				}
				k := portKey{port: pe.number(), proto: pe.protocol}
				if k.port == 0 {
					k.port = pc.number()
				}
				if k.proto == "ANY" {
					k.proto = pc.protocol
				}
				out = append(out, k)
			}
		}
	}
	return out
}

// l7Filters returns the enforcing allows on endpoint i, direction d, that
// carry L7 filters.
func (z *analysis) l7Filters(i, d int) []*allowRule {
	var out []*allowRule
	for _, p := range z.enforcing {
		for _, r := range p.rules {
			if !r.selects(z.eps[i]) {
				continue
			}
			for _, a := range r.dirs[d].allows {
				if slices.ContainsFunc(a.ports, func(pr portRule) bool { return pr.l7 == l7Filter }) {
					out = append(out, a)
				}
			}
		}
	}
	return out
}

// l7Bypass lists endpoint-direction-ports where a candidate's allow switches
// off an enforcing policy's L7 filtering. L7 filters only on default-deny
// endpoint-directions: since Cilium 1.18 the agent adds an L7 allow-all
// elsewhere. The candidate allow and the L7 rule must overlap on port and on
// peers (verified Cilium behaviour: for the same selector the L7 sets merge
// with a wildcard; across selectors, overlapping identities are unfiltered).
// Overlap is decided on the CiliumEndpoints that exist now. When either side
// matches none of them (a CronJob, an app not deployed yet), pods that start
// later may match both, so the entry is reported: when in doubt, report.
func (z *analysis) l7Bypass() []L7Bypass {
	type key struct {
		i, d int
		portKey
		cand string
	}
	seen := map[key]bool{}
	var out []L7Bypass
	for _, c := range z.cands {
		for _, rc := range c.policy.rules {
			for i, e := range z.eps {
				if !rc.selects(e) {
					continue
				}
				for d, dir := range directions {
					if !defaultDeny(z.after[i], d) || len(rc.dirs[d].allows) == 0 {
						continue
					}
					filters := z.l7Filters(i, d)
					for _, ac := range rc.dirs[d].allows {
						for _, ae := range filters {
							pc, pe := z.peers(ac), z.peers(ae)
							if !pc.overlaps(pe) && !pc.empty() && !pe.empty() {
								continue
							}
							for _, pk := range bypassed(ac, ae) {
								k := key{i: i, d: d, portKey: pk, cand: c.policy.name}
								if seen[k] {
									continue
								}
								seen[k] = true
								out = append(out, L7Bypass{Endpoint: e.Endpoint, Direction: dir, Port: pk.port, Protocol: pk.proto, Candidate: c.policy.name})
							}
						}
					}
				}
			}
		}
	}
	slices.SortStableFunc(out, func(x, y L7Bypass) int {
		return cmp.Or(cmp.Compare(x.Candidate, y.Candidate), cmp.Compare(x.Endpoint.Namespace, y.Endpoint.Namespace),
			cmp.Compare(x.Endpoint.Name, y.Endpoint.Name), cmp.Compare(dirOrder(x.Direction), dirOrder(y.Direction)),
			cmp.Compare(x.Port, y.Port), cmp.Compare(x.Protocol, y.Protocol))
	})
	return out
}

// bypassFindings returns one CNP-009 per candidate that has L7 bypass entries.
func (z *analysis) bypassFindings(bs []L7Bypass) []findings.Finding {
	var out []findings.Finding
	for _, c := range z.cands {
		n := 0
		for _, b := range bs {
			if b.Candidate == c.policy.name {
				n++
			}
		}
		if n > 0 {
			out = append(out, finding(findings.CNP009, c.child.Object, fmt.Sprintf("%d endpoint-ports lose L7 filtering", n)))
		}
	}
	return out
}
