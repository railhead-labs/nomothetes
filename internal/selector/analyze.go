package selector

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

// change is one rendered child of the change under check, parsed.
type change struct {
	child  *render.Child
	policy *policy
}

// analysis holds the state one Analyze call shares between its steps.
type analysis struct {
	eps       []endpoint
	after     []EndpointState
	all       []*policy // after the change: live minus replaced, plus primaries
	enforcing []*policy // all, minus live candidates
	cands     []change
	// applied are the policies whose rules apply after the change, for the
	// DNS check (CNP-002) and the toFQDNs check (CNP-008): enforcing, plus
	// the live candidates and the change's candidates while
	// enable-non-default-deny-policies is true. When it is false the
	// operator writes no candidate and deletes an existing one (CNP-012,
	// ShadowUnsafe), so no candidate's rules apply.
	applied   []*policy
	kubeDNS   []int // indexes of kube-dns endpoints
	peerCache map[*peers]peerSet
}

func (z *analysis) peers(a *allowRule) peerSet { return z.resolve(&a.peers) }

func (z *analysis) denyPeers(d *denyRule) peerSet { return z.resolve(&d.peers) }

func (z *analysis) resolve(p *peers) peerSet {
	if s, ok := z.peerCache[p]; ok {
		return s
	}
	s := p.resolve(z.eps)
	z.peerCache[p] = s
	return s
}

func defaultDeny(s EndpointState, d int) bool {
	if d == 0 {
		return s.IngressDefaultDeny
	}
	return s.EgressDefaultDeny
}

func policyKey(p *policy) string { return p.kind + "/" + p.namespace + "/" + p.name }

func objectKey(o *unstructured.Unstructured) string {
	return o.GetKind() + "/" + o.GetNamespace() + "/" + o.GetName()
}

func finding(code findings.Code, o *unstructured.Unstructured, detail string) findings.Finding {
	return findings.New(code, findings.Observed{Kind: o.GetKind(), Namespace: o.GetNamespace(), Name: o.GetName(), Detail: detail})
}

// Analyze computes before and after states, flips, widening, L7 bypass and
// findings for one change (design §1 principle 5, §6 `check`).
//
//   - Before counts in.Live. After counts in.Live minus in.Replace (matched by
//     kind, namespace and name) plus the primaries in in.Add. Candidates never
//     count toward default-deny: Nomothetes renders them non-enforcing.
//   - Flips compare Before and After. Each primary that turns endpoints
//     default-deny gets CNP-001; CNP-007 when it does so through deny rules
//     only; CNP-002 when an egress flip leaves no DNS allow (dnsAllowed).
//   - Widening lists endpoint-directions that are default-deny after the
//     change where a candidate allows something (CNP-011).
//   - L7Bypass lists endpoint-direction-ports where a candidate's L4-only,
//     DNS "*" or L3-only allow overlaps the peers of an enforcing policy's L7
//     rules on a default-deny endpoint (CNP-009). Peer overlap is computed
//     from CiliumEndpoint identities; peers outside them always overlap, and
//     a side whose peers match no CiliumEndpoint yet counts as overlapping.
//   - Static findings: CNP-003 (protected target), CNP-012 (a candidate while
//     enable-non-default-deny-policies is off), CNP-008 (toFQDNs with no L7
//     DNS rule on the endpoint), SPEC-002 (a child the agent would refuse).
//   - TieredPoliciesPresent gives EVAL-001 and no evaluation.
//
// Findings name the child object (kind, namespace, name); the CLI maps them to
// the policy file. Analyze returns an error only for malformed input, such as
// a nil child, a nil object in in.Replace or in.Live, or an object of another
// kind in in.Live.
func Analyze(in AnalyzeInput) (*Analysis, error) {
	out := &Analysis{Before: []EndpointState{}, After: []EndpointState{}}
	for _, o := range in.Replace {
		if o == nil {
			return nil, errors.New("selector: AnalyzeInput.Replace holds a nil object")
		}
	}
	var prims, cands []change
	for _, c := range in.Add {
		if c == nil || c.Object == nil {
			return nil, errors.New("selector: AnalyzeInput.Add holds a nil child")
		}
		p, err := parsePolicy(c.Object, in.Config)
		if err != nil {
			out.Findings = append(out.Findings, finding(findings.SPEC002, c.Object, "Cilium would refuse this policy: "+err.Error()))
			continue
		}
		switch c.Role {
		case v1alpha1.RolePrimary:
			prims = append(prims, change{child: c, policy: p})
		case v1alpha1.RoleCandidate:
			cands = append(cands, change{child: c, policy: p})
		}
	}
	changes := append(slices.Clone(prims), cands...)
	out.Findings = append(out.Findings, protectedFindings(changes, in.ProtectedNamespaces)...)
	if !in.Config.NonDefaultDenyPolicies {
		for _, c := range cands {
			out.Findings = append(out.Findings, finding(findings.CNP012, c.child.Object, "enable-non-default-deny-policies is not true, so this candidate would enforce; the operator does not write it and deletes an existing one (ShadowUnsafe)"))
		}
	}
	if in.TieredPoliciesPresent {
		out.Findings = append(out.Findings, findings.New(findings.EVAL001, findings.Observed{}))
		return out, nil
	}

	live, nps, err := parseLive(in.Live, in.Config)
	if err != nil {
		return nil, err
	}
	replaced := map[string]bool{}
	for _, o := range in.Replace {
		replaced[objectKey(o)] = true
	}
	z := &analysis{eps: parseEndpoints(in.Endpoints), cands: cands, peerCache: map[*peers]peerSet{}}
	for _, p := range live {
		if !replaced[policyKey(p)] {
			z.all = append(z.all, p)
		}
	}
	for _, c := range prims {
		z.all = append(z.all, c.policy)
	}
	for _, p := range z.all {
		if !p.candidate {
			z.enforcing = append(z.enforcing, p)
		}
	}
	z.applied = z.enforcing
	if in.Config.NonDefaultDenyPolicies {
		z.applied = slices.Clone(z.all)
		for _, c := range cands {
			z.applied = append(z.applied, c.policy)
		}
	}
	for i, e := range z.eps {
		if v, ok := lookup(e.labels, label{source: sourceK8s, key: "k8s-app"}); ok && v == "kube-dns" {
			z.kubeDNS = append(z.kubeDNS, i)
		}
	}
	out.Before = evaluate(live, nps, z.eps)
	out.After = evaluate(z.all, nps, z.eps)
	z.after = out.After

	out.Flips = flips(out.Before, out.After)
	out.Findings = append(out.Findings, z.flipFindings(prims, out.Before)...)
	out.Widening = z.widening()
	out.Findings = append(out.Findings, z.wideningFindings(out.Widening)...)
	out.L7Bypass = z.l7Bypass()
	out.Findings = append(out.Findings, z.bypassFindings(out.L7Bypass)...)
	out.Findings = append(out.Findings, z.fqdnFindings(changes)...)
	return out, nil
}

// flips lists every endpoint-direction whose default-deny differs.
func flips(before, after []EndpointState) []Flip {
	var out []Flip
	for i := range before {
		for d, dir := range directions {
			if b, a := defaultDeny(before[i], d), defaultDeny(after[i], d); b != a {
				out = append(out, Flip{Endpoint: after[i].Endpoint, Direction: dir, Before: b, After: a})
			}
		}
	}
	slices.SortStableFunc(out, func(x, y Flip) int {
		return cmp.Or(cmp.Compare(x.Endpoint.Namespace, y.Endpoint.Namespace), cmp.Compare(x.Endpoint.Name, y.Endpoint.Name),
			cmp.Compare(dirOrder(x.Direction), dirOrder(y.Direction)))
	})
	return out
}

func dirOrder(d Direction) int {
	if d == Ingress {
		return 0
	}
	return 1
}

// flipFindings returns CNP-001, CNP-007 and CNP-002 for each primary that
// turns endpoint-directions default-deny.
func (z *analysis) flipFindings(prims []change, before []EndpointState) []findings.Finding {
	var out []findings.Finding
	for _, c := range prims {
		var n [2]int
		denyOnly, noDNS := 0, 0
		for i, e := range z.eps {
			for d := range directions {
				if defaultDeny(before[i], d) || !defaultDeny(z.after[i], d) {
					continue
				}
				caused, allDenyOnly := false, true
				for _, r := range c.policy.rules {
					if r.selects(e) && r.dirs[d].defaultDeny {
						caused = true
						allDenyOnly = allDenyOnly && r.dirs[d].denyOnly
					}
				}
				if !caused {
					continue
				}
				n[d]++
				if allDenyOnly {
					denyOnly++
				}
				if d == 1 && !z.dnsAllowed(i) {
					noDNS++
				}
			}
		}
		o := c.child.Object
		if n[0]+n[1] > 0 {
			out = append(out, finding(findings.CNP001, o, fmt.Sprintf("%d endpoint-directions turn default-deny (ingress %d, egress %d)", n[0]+n[1], n[0], n[1])))
		}
		if denyOnly > 0 {
			out = append(out, finding(findings.CNP007, o, fmt.Sprintf("%d endpoint-directions turn default-deny through deny rules only", denyOnly)))
		}
		if noDNS > 0 {
			out = append(out, finding(findings.CNP002, o, fmt.Sprintf("%d endpoints turn egress default-deny with no DNS allow", noDNS)))
		}
	}
	return out
}

// portsOf returns pr's ports, or every port when the entry lists none.
func portsOf(pr portRule) []portProto {
	if len(pr.ports) == 0 {
		return []portProto{everyPort}
	}
	return pr.ports
}

// coversDNS reports whether p allows DNS over UDP. A named port counts only
// when its name contains "dns".
func coversDNS(p portProto) bool {
	if p.protocol != "UDP" && p.protocol != "ANY" {
		return false
	}
	lo, hi, ok := p.portRange()
	if !ok {
		return strings.Contains(strings.ToLower(p.port), "dns")
	}
	return lo <= 53 && 53 <= hi
}

// dnsAllowed reports whether endpoint i can still send DNS after the change,
// counting the rules of z.applied that select it. DNS reachability is a set
// of targets: each visible kube-dns endpoint, and one "outside" target for a
// resolver without a CiliumEndpoint (node-local DNS, an external resolver).
//
// An egress allow that covers UDP 53 (coversDNS on portsOf each toPorts
// entry), or is L3-only, adds the targets it reaches:
//   - each kube-dns endpoint its peers select, or every one for all peers;
//   - the outside target when its peers are all or include an explicit
//     non-endpoint peer (peerSet.explicitExternal: an entity other than
//     health, init and none, or CIDR, CIDR-set, FQDN, node or group peers).
//     An endpoint selector reaches DNS only through the kube-dns endpoints
//     it selects, even when it may also match identities without a
//     CiliumEndpoint (a reserved: key, or only NotIn and DoesNotExist after
//     scoping): such a selector can exclude kube-dns while still counting
//     as external;
//   - when no kube-dns endpoint is visible, the outside target, whatever
//     its peers.
//
// An egress deny that covers UDP 53 by the same test, or is L3-only, then
// removes the targets it reaches, wherever the allow comes from:
//   - each kube-dns endpoint its peers select, or every one for all peers;
//   - the outside target when its peers are all or include any peer outside
//     the CiliumEndpoint set (peerSet.external): an entity other than health,
//     init and none (world, host, remote-node, cluster, kube-apiserver,
//     ingress, unmanaged and the rest), CIDR, CIDR-set, node or group peers,
//     and selectors that may match identities without a CiliumEndpoint. This
//     is conservative: any of them may be the resolver;
//   - when no kube-dns endpoint is visible, the outside target when its
//     peers select any peer (!peerSet.empty), endpoints included. In that
//     case the outside target stands for the resolver wherever it is, which
//     may be an endpoint without the kube-dns label, so a deny on the
//     endpoints an allow reaches must cancel it. This is conservative too: a
//     deny on endpoints also cancels an allow to a non-endpoint peer.
//
// Deny wins over allow: Cilium 1.18.17 inserts a deny map entry that deletes
// every allow on the same or a narrower port and protocol for the same
// identity, and drops a later allow such a deny covers (pkg/policy/mapstate.go
// insertWithChanges; the datapath picks a deny over an allow). An L3-only
// deny is merged as port 0 with protocol ANY (pkg/policy/rule.go mergeEgress),
// which covers every port. Cilium 1.19.11 and 1.20.5 encode deny above allow
// at one priority: pkg/policy/types/entry.go NewMapStateEntry gives a deny
// the low precedence byte precedenceByteDeny (255) and an allow
// precedenceByteAllow (1), and mapstate.go insertWithChanges keeps the
// higher precedence (1.20.5 also has Priority.ToDenyPrecedence, which 1.19.11
// lacks). CNP and CCNP rules carry no priority: pkg/policy/utils/parserules.go
// RulesToPolicyEntries sets none at 1.19.11 and 1.20.5 (1.20.5 puts each in
// the Normal tier). A deny applies whether or not its rule is default-deny.
//
// DNS is allowed when at least one target is left.
func (z *analysis) dnsAllowed(i int) bool {
	outside := len(z.kubeDNS)
	reached := make([]bool, outside+1) // kube-dns targets by index in z.kubeDNS, then outside
	reach := func(ps peerSet, outsideToo, v bool) {
		if ps.all || outsideToo {
			reached[outside] = v
		}
		for t, k := range z.kubeDNS {
			if ps.all || ps.eps[k] {
				reached[t] = v
			}
		}
	}
	for _, p := range z.applied {
		for _, r := range p.rules {
			if !r.selects(z.eps[i]) {
				continue
			}
			for _, a := range r.dirs[1].allows {
				if a.l3Only || slices.ContainsFunc(a.ports, func(pr portRule) bool { return slices.ContainsFunc(portsOf(pr), coversDNS) }) {
					ps := z.peers(a)
					reach(ps, ps.explicitExternal || len(z.kubeDNS) == 0, true)
				}
			}
		}
	}
	for _, p := range z.applied {
		for _, r := range p.rules {
			if !r.selects(z.eps[i]) {
				continue
			}
			for _, d := range r.dirs[1].denies {
				if d.l3Only || slices.ContainsFunc(d.ports, coversDNS) {
					ps := z.denyPeers(d)
					reach(ps, ps.external || (len(z.kubeDNS) == 0 && !ps.empty()), false)
				}
			}
		}
	}
	return slices.Contains(reached, true)
}

// protectedFindings returns CNP-003 for each child that targets a protected
// namespace: a CNP in one, or a CCNP whose selector does not exclude every
// protected namespace.
func protectedFindings(changes []change, protected []string) []findings.Finding {
	var out []findings.Finding
	for _, c := range changes {
		if detail, ok := protectedTarget(c.policy, protected); ok {
			out = append(out, finding(findings.CNP003, c.child.Object, detail))
		}
	}
	return out
}

func protectedTarget(p *policy, protected []string) (string, bool) {
	if p.kind == kindCNP {
		if slices.Contains(protected, p.namespace) {
			return "namespace " + p.namespace + " is protected", true
		}
		return "", false
	}
	for _, r := range p.rules {
		if r.node {
			continue
		}
		for _, ns := range protected {
			if !excludesNamespace(r.subject, ns) {
				return "the selector does not exclude protected namespace " + ns, true
			}
		}
	}
	return "", false
}

// excludesNamespace reports whether reqs can never select a pod in namespace
// ns: some requirement on the namespace label, or on the
// kubernetes.io/metadata.name namespace label, rules it out.
func excludesNamespace(reqs []requirement, ns string) bool {
	for _, r := range reqs {
		k := keyLabel(r.key)
		if k.source != sourceK8s && k.source != sourceAny {
			continue
		}
		if k.key != "io.kubernetes.pod.namespace" && k.key != "io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name" {
			continue
		}
		switch r.op {
		case opIn:
			if !slices.Contains(r.values, ns) {
				return true
			}
		case opNotIn:
			if slices.Contains(r.values, ns) {
				return true
			}
		case opDoesNotExist:
			return true
		}
	}
	return false
}
