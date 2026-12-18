package selector

import (
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// fqdnFindings returns CNP-008 for each child with toFQDNs on endpoints where
// no policy that applies after the change has an L7 DNS rule. The DNS proxy
// learns FQDN addresses only from such a rule. It counts the same policies as
// the DNS check (z.applied): live candidates and the change's own candidates
// count only while enable-non-default-deny-policies is true, because
// otherwise the operator writes no candidate and deletes an existing one
// (CNP-012, ShadowUnsafe).
func (z *analysis) fqdnFindings(changes []change) []findings.Finding {
	var out []findings.Finding
	for _, c := range changes {
		missing := 0
		for i, e := range z.eps {
			usesFQDN := slices.ContainsFunc(c.policy.rules, func(r *rule) bool {
				return r.selects(e) && slices.ContainsFunc(r.dirs[1].allows, func(a *allowRule) bool { return a.fqdn })
			})
			if usesFQDN && !hasDNSRule(z.applied, z.eps[i]) {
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
