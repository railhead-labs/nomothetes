package selector

import (
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// fqdnFindings returns CNP-008 for each child with toFQDNs on endpoints where
// no policy, the change's own candidates included, has an L7 DNS rule. The
// DNS proxy learns FQDN addresses only from such a rule.
func (z *analysis) fqdnFindings(changes []change) []findings.Finding {
	withCands := slices.Clone(z.all)
	for _, c := range z.cands {
		withCands = append(withCands, c.policy)
	}
	var out []findings.Finding
	for _, c := range changes {
		missing := 0
		for i, e := range z.eps {
			usesFQDN := slices.ContainsFunc(c.policy.rules, func(r *rule) bool {
				return r.selects(e) && slices.ContainsFunc(r.dirs[1].allows, func(a *allowRule) bool { return a.fqdn })
			})
			if usesFQDN && !hasDNSRule(withCands, z.eps[i]) {
				missing++
			}
		}
		if missing > 0 {
			out = append(out, finding(findings.CNP008, c.child.Object, fmt.Sprintf("%d endpoints have no L7 DNS rule", missing)))
		}
	}
	return out
}

func hasDNSRule(ps []*policy, e endpoint) bool {
	for _, p := range ps {
		for _, r := range p.rules {
			if !r.selects(e) {
				continue
			}
			for _, a := range r.dirs[1].allows {
				if slices.ContainsFunc(a.ports, func(pr portRule) bool { return pr.dns }) {
					return true
				}
			}
		}
	}
	return false
}
