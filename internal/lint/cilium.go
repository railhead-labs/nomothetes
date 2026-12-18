package lint

import (
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/internal/bundles"
	"github.com/nomothetes/nomothetes/internal/findings"
)

// emit builds one finding for the document being linted.
type emit func(code findings.Code, detail string) findings.Finding

// worldEntities are the entities that cover traffic outside the cluster.
var worldEntities = map[string]bool{"world": true, "world-ipv4": true, "world-ipv6": true, "all": true}

// cidrFields are peer fields that name addresses outside label selection.
var cidrFields = []string{"fromCIDR", "fromCIDRSet", "toCIDR", "toCIDRSet", "toGroups"}

// removedL7Types are the L7 rule types Cilium 1.20 removed.
var removedL7Types = []string{"kafka", "l7proto", "l7"}

// l7Status is what a Cilium minor says about one L7 rule type.
type l7Status int

const (
	l7Supported l7Status = iota
	l7Deprecated
	l7Removed
)

// l7Support returns the status of an L7 rule type on a Cilium minor:
// l7proto and l7 (proxylib) are deprecated in 1.18, Kafka in 1.19, and all
// three are removed in 1.20.
func l7Support(ruleType string, minor int) l7Status {
	switch {
	case minor >= 20:
		return l7Removed
	case ruleType == "kafka" && minor == 19:
		return l7Deprecated
	case ruleType != "kafka":
		return l7Deprecated
	}
	return l7Supported
}

// ciliumFindings runs the static checks on one CNP or CCNP object. prefix is
// the object's path inside the document ("" for a bare object, or
// "spec.resource" and "spec.candidate" inside a ManagedPolicy).
func ciliumFindings(obj map[string]any, prefix string, minor int, f emit) []findings.Finding {
	if minor == 0 {
		minor = bundles.NewestCiliumMinor
	}
	var out []findings.Finding
	at := func(p string) string {
		if prefix == "" {
			return p
		}
		return prefix + "." + p
	}
	fqdnAt, hasDNS := "", false
	for _, rs := range ruleSets(obj) {
		path, r := rs.path, rs.rule
		// A null nodeSelector is absent, as in render's checkCilium: the CRD
		// gives it no nullable and no default, so the API server prunes the null.
		if v, ok := r["nodeSelector"]; ok && v != nil {
			out = append(out, f(findings.CNP006, at(path+".nodeSelector")))
		}
		for _, side := range []string{"ingress", "egress"} {
			list, _ := r[side].([]any)
			for j, e := range list {
				item, ok := e.(map[string]any)
				if !ok {
					continue // the schema check reports it
				}
				here := at(fmt.Sprintf("%s.%s[%d]", path, side, j))
				if emptyRule(item) {
					out = append(out, f(findings.CNP004, here))
					continue
				}
				if p := worldPeer(item); p != "" {
					out = append(out, f(findings.CNP005, here+"."+p))
				} else if peerlessNamesNothing(item) {
					// Not `continue`: the rule's L7 checks below still apply.
					out = append(out, f(findings.CNP004, here))
				}
				if fqdnRule(item["toFQDNs"]) && fqdnAt == "" {
					fqdnAt = here + ".toFQDNs"
				}
				ports, _ := item["toPorts"].([]any)
				for k, pe := range ports {
					pr, _ := pe.(map[string]any)
					rules, _ := pr["rules"].(map[string]any)
					if dns, ok := rules["dns"].([]any); ok && len(dns) > 0 && side == "egress" {
						hasDNS = true
					}
					for _, t := range removedL7Types {
						if !nonEmpty(rules[t]) {
							continue
						}
						where := fmt.Sprintf("%s.toPorts[%d].rules.%s", here, k, t)
						switch l7Support(t, minor) {
						case l7Removed:
							out = append(out, f(findings.CNP013, where))
						case l7Deprecated:
							out = append(out, f(findings.CNP014, where))
						}
					}
				}
			}
		}
	}
	if fqdnAt != "" && !hasDNS {
		out = append(out, f(findings.CNP008, fqdnAt))
	}
	return out
}

// withoutRemovedL7 returns a copy of obj without the L7 rule types Cilium 1.20
// removed, and without any rules object that this removal leaves empty.
// CNP-013 reports those rules; the schema check must not report them again.
// It removes only what CNP-013 reports (a non-empty value). An empty or null
// removed type and a rules object that was empty already stay for the schema
// check, which reports them as the API server would: on 1.20, an unknown field
// and a rules object that matches no oneOf branch.
func withoutRemovedL7(obj map[string]any) map[string]any {
	c := runtime.DeepCopyJSON(obj)
	for _, rs := range ruleSets(c) {
		for _, side := range []string{"ingress", "egress"} {
			list, _ := rs.rule[side].([]any)
			for _, e := range list {
				item, _ := e.(map[string]any)
				ports, _ := item["toPorts"].([]any)
				for _, pe := range ports {
					pr, _ := pe.(map[string]any)
					rules, ok := pr["rules"].(map[string]any)
					if !ok {
						continue
					}
					removed := false
					for _, t := range removedL7Types {
						if nonEmpty(rules[t]) {
							delete(rules, t)
							removed = true
						}
					}
					if removed && len(rules) == 0 {
						delete(pr, "rules")
					}
				}
			}
		}
	}
	return c
}

// ruleSet is one Cilium rule object and its path.
type ruleSet struct {
	path string
	rule map[string]any
}

// ruleSets returns the "spec" and "specs[i]" rule objects, in order.
func ruleSets(obj map[string]any) []ruleSet {
	var out []ruleSet
	if s, ok := obj["spec"].(map[string]any); ok {
		out = append(out, ruleSet{"spec", s})
	}
	if list, ok := obj["specs"].([]any); ok {
		for i, e := range list {
			if s, ok := e.(map[string]any); ok {
				out = append(out, ruleSet{fmt.Sprintf("specs[%d]", i), s})
			}
		}
	}
	return out
}

// worldPeer returns the first peer field of an allow rule that reaches world,
// a CIDR or a wildcard FQDN; "toPorts" or "icmps" for a rule with no L3 peer
// that names a port or an ICMP field (namedL4); or "".
func worldPeer(item map[string]any) string {
	for _, k := range []string{"fromEntities", "toEntities"} {
		list, _ := item[k].([]any)
		for _, e := range list {
			if s, ok := e.(string); ok && worldEntities[s] {
				return k
			}
		}
	}
	for _, k := range cidrFields {
		if nonEmpty(item[k]) {
			return k
		}
	}
	list, _ := item["toFQDNs"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		if p, ok := m["matchPattern"].(string); ok && strings.Contains(p, "*") {
			return "toFQDNs"
		}
	}
	// Cilium 1.18.17 pkg/policy/rule.go: for a rule without an L3 peer,
	// mergeIngress and mergeEgress get an empty, non-nil peer list. For each
	// toPorts or icmps entry they replace it with the wildcard endpoint
	// selector ("an empty slice of EndpointSelector indicates that the rule
	// allows all at L3", around lines 392 and 587), so the rule allows those
	// ports or ICMP types from or to every identity, world included. A rule
	// with no field at all has nothing to iterate, and the L3-only branch
	// needs a non-empty peer list, so it merges nothing: it turns its
	// direction on and allows nothing (CNP-004, emptyRule). Only the ports and
	// ICMP fields an entry names are merged (namedL4), so a peerless rule whose
	// entries name none merges nothing too (CNP-004, peerlessNamesNothing).
	if !hasL3Peer(item) {
		return namedL4(item)
	}
	return ""
}

// l4Lists pairs each L4 list of an allow rule with the field of its entries
// that Cilium merges.
var l4Lists = [][2]string{{"toPorts", "ports"}, {"icmps", "fields"}}

// namedL4 returns "toPorts" when an entry of the rule's toPorts list names a
// port, "icmps" when an entry of its icmps list names an ICMP field, or "".
// An entry names one only through a non-empty ports or fields list; a null is
// absent, as the API server prunes it.
//
// Cilium 1.18.17 merges a rule's L4 entries one port at a time:
// pkg/policy/rule.go mergeIngress and mergeEgress loop over each toPorts
// entry's GetPortProtocols (around lines 420 and 612), which is the entry's
// ports list (PortRule.GetPortProtocols, pkg/policy/api/l4.go around line
// 240), and over each icmps entry's fields (ICMPRule.GetPortProtocols,
// pkg/policy/api/icmp.go around line 172; loops around lines 464 and 656). An
// entry without ports or fields merges nothing. Both shapes are valid: the CRD
// schema requires neither list and sets no minItems, and PortRule.sanitize
// and ICMPRule.verify (pkg/policy/api/rule_validation.go around lines 564 and
// 667) check only the ports and fields an entry has. An entry with L7 rules
// (http, kafka, l7proto), serverNames, a listener or TLS contexts and no
// ports is valid too, and Cilium allows nothing for it: with no port, its L7
// rules attach to no L4 filter. (DNS rules without ports are the exception:
// L7Rules.sanitize, around line 529, rejects them, "port 53 must be specified
// for DNS rules".)
func namedL4(item map[string]any) string {
	for _, l := range l4Lists {
		list, _ := item[l[0]].([]any)
		for _, e := range list {
			entry, _ := e.(map[string]any)
			if inner, ok := entry[l[1]].([]any); ok && len(inner) > 0 {
				return l[0]
			}
		}
	}
	return ""
}

// peerlessNamesNothing reports whether an allow rule has no L3 peer and a
// non-empty toPorts or icmps list whose entries name no port and no ICMP field,
// such as `toPorts: [{}]`, `toPorts: [{ports: null}]` or `icmps: [{fields: []}]`.
// Like `- {}`, such a rule turns its direction on and allows nothing (namedL4).
func peerlessNamesNothing(item map[string]any) bool {
	if hasL3Peer(item) || namedL4(item) != "" {
		return false
	}
	for _, l := range l4Lists {
		if list, ok := item[l[0]].([]any); ok && len(list) > 0 {
			return true
		}
	}
	return false
}

// l3PeerFields are the L3 peer fields of an allow rule, as Cilium 1.18.17
// lists them in pkg/policy/api/rule_validation.go (IngressCommonRule.sanitize,
// EgressCommonRule.l3Members and EgressRule.l3Members). fromRequires and
// toRequires are not among them: they only constrain other rules, and a rule
// that has nothing else stays an L3 wildcard.
var l3PeerFields = []string{
	"fromEndpoints", "fromCIDR", "fromCIDRSet", "fromEntities", "fromNodes", "fromGroups",
	"toEndpoints", "toCIDR", "toCIDRSet", "toEntities", "toServices", "toGroups", "toNodes", "toFQDNs",
}

// emptyAddsNoPeer are the L3 peer fields whose empty list adds no selector,
// so the rule stays an L3 wildcard. Cilium treats an explicitly empty list of
// any other peer field as selecting nothing (pkg/policy/api/ingress.go
// GetSourceEndpointSelectorsWithRequirements, egress.go
// getDestinationEndpointSelectorsWithRequirements).
var emptyAddsNoPeer = []string{"fromGroups", "toGroups", "toServices", "toFQDNs"}

// hasL3Peer reports whether an allow rule names an L3 peer. A null is absent:
// the API server prunes it, so Cilium never sees it.
func hasL3Peer(item map[string]any) bool {
	for _, k := range l3PeerFields {
		v := item[k]
		switch {
		case v == nil:
		case k == "toFQDNs":
			if fqdnRule(v) {
				return true
			}
		case slices.Contains(emptyAddsNoPeer, k):
			if nonEmpty(v) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// fqdnRule reports whether a toFQDNs value holds an entry with a field that
// is not null. The API server prunes an entry whose fields are all null to
// {}, which the schema rejects (SPEC-002), so such an entry is no toFQDNs rule.
func fqdnRule(v any) bool {
	list, _ := v.([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		for _, x := range m {
			if x != nil {
				return true
			}
		}
	}
	return false
}

// emptyRule reports whether an allow rule has no field once nulls are pruned,
// as the API server prunes them: `- {}` and `- {fromEndpoints: null}` alike.
func emptyRule(item map[string]any) bool {
	for _, v := range item {
		if v != nil {
			return false
		}
	}
	return true
}

func nonEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case string:
		return t != ""
	}
	return true
}
