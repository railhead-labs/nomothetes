package render

import (
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
)

// Field names of Cilium rules that the renderer reads or changes.
const (
	fieldIngress           = "ingress"
	fieldEgress            = "egress"
	fieldIngressDeny       = "ingressDeny"
	fieldEgressDeny        = "egressDeny"
	fieldEndpointSelector  = "endpointSelector"
	fieldNodeSelector      = "nodeSelector"
	fieldEnableDefaultDeny = "enableDefaultDeny"
	fieldLog               = "log"
	fieldToPorts           = "toPorts"
	fieldRules             = "rules"
)

// L7Type is the L7 rule type of one toPorts entry.
type L7Type string

const (
	L7None  L7Type = ""        // no L7 rules: L4 only
	L7HTTP  L7Type = "http"    // toPorts[].rules.http
	L7Kafka L7Type = "kafka"   // toPorts[].rules.kafka; removed in Cilium 1.20
	L7DNS   L7Type = "dns"     // toPorts[].rules.dns
	L7Proto L7Type = "l7proto" // toPorts[].rules.l7proto and .l7 (proxylib); removed in Cilium 1.20
)

// l7Type returns the L7 type of one toPorts entry. A key counts when it is
// present, even if its value is empty. More than one type is InvalidSpec,
// because Cilium rejects it and a first-policy candidate could not choose.
func l7Type(portRule map[string]any, path string) (L7Type, string, error) {
	rules, ok, err := optMap(portRule, fieldRules, path+"."+fieldRules)
	if err != nil || !ok {
		return L7None, "", err
	}
	var found []L7Type
	var key string
	for _, k := range []string{"http", "kafka", "dns", "l7proto", "l7"} {
		if _, present := rules[k]; !present {
			continue
		}
		t := L7Type(k)
		if k == "l7" {
			t = L7Proto
		}
		if len(found) > 0 && found[len(found)-1] == t {
			continue // l7proto together with l7 is one type
		}
		found = append(found, t)
		key = k
	}
	switch len(found) {
	case 0:
		return L7None, "", nil
	case 1:
		return found[0], key, nil
	}
	return L7None, "", invalid(path+"."+fieldRules, "may hold only one L7 rule type (http, kafka, dns or l7proto); Cilium rejects more")
}

// msgL7WithoutL7Proto is the InvalidSpec message for an l7 list that Cilium
// rejects because it has no l7proto.
const msgL7WithoutL7Proto = "may only be set with a non-empty l7proto: Cilium rejects l7 rules without one"

// l7WithoutL7Proto reports whether a toPorts entry holds an l7 value (present
// and not null) that Cilium 1.18 and 1.19 reject for want of an l7proto. When
// kafkaRemoved (minor 0, or 20 and later), checkCilium refuses every l7
// before it asks this.
//   - l7proto absent, or null (the API server prunes it): the CRD gives rules
//     a oneOf that needs an http, kafka, dns or l7proto key
//     (ciliumnetworkpolicies.yaml: 1.18.17 line 717, 1.19.11 line 724, and
//     the same in specs and in the CCNP), so the API server rejects the
//     object whatever the l7 list holds. l7Type already refuses http, kafka
//     or dns beside l7.
//   - l7proto "": the CRD is satisfied, and L7Rules.sanitize rejects
//     `pr.L7 != nil && pr.L7Proto == ""` (pkg/policy/api/rule_validation.go:
//     1.18.17 line 542, 1.19.11 line 528), which every agent and the
//     operator's validator run. PortRule.sanitize calls it only when
//     !pr.Rules.IsEmpty() (1.18.17 line 617, 1.19.11 line 603), and IsEmpty
//     counts list lengths (L7Rules.Len in pkg/policy/api/l4.go), so an empty
//     l7 list beside l7proto "" is L4 only and accepted. A value of the wrong
//     type is not empty (the CRD rejects it).
func l7WithoutL7Proto(portRule map[string]any) bool {
	rules, _ := portRule[fieldRules].(map[string]any)
	l7 := rules["l7"]
	if l7 == nil {
		return false
	}
	proto, present := rules["l7proto"]
	if !present || proto == nil {
		return true
	}
	if proto != "" {
		return false
	}
	list, isList := l7.([]any)
	return !isList || len(list) > 0
}

// kafkaRemoved reports whether Kafka and l7proto rules are gone in this
// Cilium minor. 0 (unknown) renders with the newest supported minor, 1.20.
// Minors below 18 are unsupported; they render like 1.18.
func kafkaRemoved(ciliumMinor int) bool { return ciliumMinor == 0 || ciliumMinor >= 20 }

// checkCilium refuses Cilium content the renderer must not write. It runs on
// both embedded objects; in is the decoded object and its context.
func checkCilium(in *input, opts Options) error {
	rules, err := rulesOf(in.obj, in.base)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		// DESIGN DEVIATION (M0.02): the Cilium operator reports Valid=True for a
		// policy without rules, while agents reject it ("empty policy") or
		// import nothing, so neither the probe nor Valid would catch it.
		return invalid(join(in.base, fieldSpec), "must hold at least one rule in spec or specs: Cilium agents reject or ignore a policy without rules")
	}
	for _, r := range rules {
		p := join(in.base, r.path)
		hasSelector := false
		for _, f := range []string{fieldEndpointSelector, fieldNodeSelector} {
			sel, ok, err := optMap(r.m, f, p+"."+f)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			hasSelector = true
			if _, err := mapList(sel, "matchExpressions", p+"."+f+".matchExpressions"); err != nil {
				return err
			}
		}
		if !hasSelector {
			// DESIGN DEVIATION (M0.02): the CRD rejects this too (oneOf). Refusing
			// it here guarantees Probe can make every rule select nothing.
			return invalid(p, "needs an endpointSelector or a nodeSelector")
		}
		// A null nodeSelector is absent, as in optMap: the CRD gives it no
		// nullable and no default, so the API server prunes the null.
		if v, ok := r.m[fieldNodeSelector]; ok && v != nil {
			if in.kind.Kind == kinds.CiliumNetworkPolicy.Kind {
				return invalid(p+"."+fieldNodeSelector, "a CiliumNetworkPolicy may not use nodeSelector: every Cilium agent rejects it")
			}
			if in.role == v1alpha1.RoleCandidate {
				return invalid(p+"."+fieldNodeSelector, "a candidate CiliumClusterwideNetworkPolicy may not use nodeSelector: bpf_host emits no verdict for default-allowed traffic")
			}
		}
		log, ok, err := optMap(r.m, fieldLog, p+"."+fieldLog)
		if err != nil {
			return err
		}
		if v, isString := log["value"].(string); ok && isString && strings.HasPrefix(v, LogPrefix) {
			return invalid(p+".log.value", "may not start with \"nmt:\": the prefix is reserved for Nomothetes candidates")
		}
		ruleCount := 0
		for _, dir := range []string{fieldIngress, fieldEgress, fieldIngressDeny, fieldEgressDeny} {
			list, err := mapList(r.m, dir, p+"."+dir)
			if err != nil {
				return err
			}
			ruleCount += len(list)
			if dir == fieldIngressDeny || dir == fieldEgressDeny {
				continue // deny rules have no L7; candidates drop them, primaries copy them
			}
			for i, allow := range list {
				ap := at(p+"."+dir, i)
				ports, err := mapList(allow, fieldToPorts, ap+"."+fieldToPorts)
				if err != nil {
					return err
				}
				for j, pr := range ports {
					pp := at(ap+"."+fieldToPorts, j)
					t, key, err := l7Type(pr, pp)
					if err != nil {
						return err
					}
					if (t == L7Kafka || t == L7Proto) && kafkaRemoved(opts.CiliumMinor) {
						return invalid(pp+".rules."+key, "Kafka, l7proto and l7 rules were removed in Cilium 1.20")
					}
					if t == L7Proto && l7WithoutL7Proto(pr) {
						return invalid(pp+".rules.l7", msgL7WithoutL7Proto)
					}
				}
			}
		}
		if ruleCount == 0 {
			// The CRD only needs one of the four lists to be present, but
			// Rule.Sanitize in every agent rejects a rule whose four lists are
			// all empty, and CiliumNetworkPolicy.Parse then drops the whole
			// policy. The operator's validator also runs Sanitize (1.18 and
			// 1.19: operator/pkg/networkpolicy/cell.go; 1.20: validator.go), so
			// the probe would report Valid=False too; refusing here gives the
			// author a lint-time error at the rule's path instead.
			return invalid(p, "needs at least one non-empty ingress, ingressDeny, egress or egressDeny list: every Cilium agent rejects a rule without one")
		}
	}
	return nil
}
