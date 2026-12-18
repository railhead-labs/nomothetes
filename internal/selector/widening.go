package selector

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/nomothetes/nomothetes/internal/findings"
)

// widening lists endpoint-directions that are default-deny after the change
// where a candidate allows something.
func (z *analysis) widening() []Widening {
	var out []Widening
	for _, c := range z.cands {
		for i, e := range z.eps {
			for d, dir := range directions {
				if !defaultDeny(z.after[i], d) {
					continue
				}
				if slices.ContainsFunc(c.policy.rules, func(r *rule) bool { return r.selects(e) && len(r.dirs[d].allows) > 0 }) {
					out = append(out, Widening{Endpoint: e.Endpoint, Direction: dir, Candidate: c.policy.name})
				}
			}
		}
	}
	slices.SortStableFunc(out, func(x, y Widening) int {
		return cmp.Or(cmp.Compare(x.Candidate, y.Candidate), cmp.Compare(x.Endpoint.Namespace, y.Endpoint.Namespace),
			cmp.Compare(x.Endpoint.Name, y.Endpoint.Name), cmp.Compare(dirOrder(x.Direction), dirOrder(y.Direction)))
	})
	return out
}

// wideningFindings returns one CNP-011 per candidate that has widening entries.
func (z *analysis) wideningFindings(ws []Widening) []findings.Finding {
	var out []findings.Finding
	for _, c := range z.cands {
		n := 0
		for _, w := range ws {
			if w.Candidate == c.policy.name {
				n++
			}
		}
		if n > 0 {
			out = append(out, finding(findings.CNP011, c.child.Object, fmt.Sprintf("%d endpoint-directions are already default-deny", n)))
		}
	}
	return out
}
