package render

// proxyFields are toPorts fields that send traffic through the proxy without
// being L7 rules. A first-policy candidate drops them with its L7 rules.
var proxyFields = []string{"listener", "originatingTLS", "serverNames", "terminatingTLS"}

// ChangeKind names one change Render makes to a candidate beyond the two it
// always makes (enableDefaultDeny false in both directions, and spec.log).
type ChangeKind string

const (
	// ChangeDenyRemoved: an ingressDeny or egressDeny list was removed.
	ChangeDenyRemoved ChangeKind = "DenyRemoved"
	// ChangeEmptyRuleAdded: a direction that held only deny rules became
	// "- {}", so the direction stays on and its flip is still measured. Also
	// ingress "- {}" for a rule whose only rule lists were empty deny lists,
	// so the rule keeps the rule list the CRD requires.
	ChangeEmptyRuleAdded ChangeKind = "EmptyRuleAdded"
	// ChangeL7Removed: first policy only. toPorts[].rules other than DNS was
	// removed, leaving an L4 allow. Detail names the type (http, kafka, l7proto).
	ChangeL7Removed ChangeKind = "L7Removed"
	// ChangeDNSWidened: first policy only. DNS rules that did not already let
	// every name pass became matchPattern "*".
	ChangeDNSWidened ChangeKind = "DNSWidened"
	// ChangeProxyFieldRemoved: first policy only. listener, originatingTLS,
	// serverNames or terminatingTLS was removed (the field ends the path).
	ChangeProxyFieldRemoved ChangeKind = "ProxyFieldRemoved"
)

// Change is one change Render made to a candidate. Path is relative to the
// embedded object and to the child, for example "spec.egress[0].toPorts[1].rules";
// it holds only field names and indexes. Detail is fixed text or "".
type Change struct {
	Kind   ChangeKind `json:"kind"`
	Path   string     `json:"path"`
	Detail string     `json:"detail,omitempty"`
}

// shadowCilium turns a copy of the embedded candidate into the candidate's
// content (design §3 "Cilium candidate"). in.obj was checked by checkCilium.
func shadowCilium(in *input, owner Owner, firstPolicy bool) ([]Change, error) {
	rules, err := rulesOf(in.obj, in.base)
	if err != nil {
		return nil, err
	}
	var changes []Change
	for _, r := range rules {
		removedDenyList := false
		for _, d := range [][2]string{{fieldIngress, fieldIngressDeny}, {fieldEgress, fieldEgressDeny}} {
			allowKey, denyKey := d[0], d[1]
			deny, err := mapList(r.m, denyKey, join(in.base, r.path+"."+denyKey))
			if err != nil {
				return nil, err
			}
			if v, present := r.m[denyKey]; present {
				delete(r.m, denyKey)
				removedDenyList = removedDenyList || v != nil
				if len(deny) > 0 {
					changes = append(changes, Change{Kind: ChangeDenyRemoved, Path: r.path + "." + denyKey})
				}
			}
			allow, err := mapList(r.m, allowKey, join(in.base, r.path+"."+allowKey))
			if err != nil {
				return nil, err
			}
			if len(deny) > 0 && len(allow) == 0 {
				// DESIGN DEVIATION (M0.02): always, even when the author set
				// enableDefaultDeny false. Otherwise a policy whose every
				// direction is deny-only would have no rule list left, which
				// the CRD rejects. With enableDefaultDeny false, "- {}" flips nothing.
				r.m[allowKey] = []any{map[string]any{}}
				changes = append(changes, Change{Kind: ChangeEmptyRuleAdded, Path: r.path + "." + allowKey})
			}
			if firstPolicy {
				for i, a := range allow {
					c, err := reduceL7(a, at(r.path+"."+allowKey, i))
					if err != nil {
						return nil, err
					}
					changes = append(changes, c...)
				}
			}
		}
		if removedDenyList && r.m[fieldIngress] == nil && r.m[fieldEgress] == nil {
			// The rule's only rule lists were empty deny lists, so neither
			// direction got "- {}" above. The CRD requires one of ingress,
			// ingressDeny, egress or egressDeny to be present (anyOf required),
			// so without a list the API server would reject the candidate
			// although it accepts the author's object. "- {}" allows nothing,
			// and with enableDefaultDeny false it makes nothing default-deny.
			r.m[fieldIngress] = []any{map[string]any{}}
			changes = append(changes, Change{Kind: ChangeEmptyRuleAdded, Path: r.path + "." + fieldIngress})
		}
		r.m[fieldEnableDefaultDeny] = map[string]any{"ingress": false, "egress": false}
		r.m[fieldLog] = map[string]any{"value": CandidateLogValue(owner.UID)}
	}
	return changes, nil
}

// reduceL7 reduces one allow rule of a first-policy candidate to L4: every
// L7 rule except DNS is removed, DNS patterns become matchPattern "*" (so
// toFQDNs keeps working), and proxy-only fields are removed. path is the allow
// rule's path relative to the object. An entry whose L7 rules Cilium does not
// act on (l7Empty: an empty or null list, or an empty l7proto) is L4 only in
// Cilium, so its rules stay as written and no Change is recorded.
//
// DESIGN DEVIATION (M0.02, rationale only): design §3 reduces L7 so the
// candidate cannot drop traffic. Since Cilium 1.18.0 the agent adds an L7
// allow-all on endpoints that are not default-deny, so verbatim L7 would not
// drop traffic there (verified). The reduction stays for another reason: it
// keeps the candidate from redirecting live traffic through the proxy
// (connection resets when Envoy restarts, HTTP parsing of every connection on
// the port) on endpoints the policy does not govern yet. Proxy-only fields go
// for the same reason. The reduction is what creates l7-bypass, which check
// (M0.06) reports.
func reduceL7(allow map[string]any, path string) ([]Change, error) {
	ports, err := mapList(allow, fieldToPorts, path+"."+fieldToPorts)
	if err != nil {
		return nil, err
	}
	var changes []Change
	for j, pr := range ports {
		pp := at(path+"."+fieldToPorts, j)
		t, _, err := l7Type(pr, pp)
		if err != nil {
			return nil, err
		}
		if t != L7None && l7Empty(pr, t) {
			t = L7None // no proxy redirect in Cilium: leave the rules as written
		}
		switch t {
		case L7None:
		case L7DNS:
			if !dnsAny(pr) {
				changes = append(changes, Change{Kind: ChangeDNSWidened, Path: pp + ".rules.dns"})
			}
			pr[fieldRules] = map[string]any{"dns": []any{map[string]any{"matchPattern": "*"}}}
		default:
			delete(pr, fieldRules)
			changes = append(changes, Change{Kind: ChangeL7Removed, Path: pp + "." + fieldRules, Detail: string(t)})
		}
		for _, f := range proxyFields {
			if _, present := pr[f]; present {
				delete(pr, f)
				changes = append(changes, Change{Kind: ChangeProxyFieldRemoved, Path: pp + "." + f})
			}
		}
	}
	return changes, nil
}

// l7Empty reports whether a toPorts entry of L7 type t (from l7Type, which
// counts a key even when its value is empty) holds no L7 rule that makes
// Cilium redirect the port to a proxy. Cilium picks an L7 parser only for a
// non-empty dns, http or kafka list, or a non-empty l7proto; an l7 list counts
// only through l7proto (createL4Filter in pkg/policy/l4.go, 1.18.17 to
// 1.20.5). A value of the wrong type is not empty, so it is reduced as before.
func l7Empty(portRule map[string]any, t L7Type) bool {
	rules, _ := portRule[fieldRules].(map[string]any)
	if t == L7Proto {
		v := rules["l7proto"]
		return v == nil || v == ""
	}
	v := rules[string(t)]
	if v == nil {
		return true
	}
	list, isList := v.([]any)
	return isList && len(list) == 0
}

// dnsAny reports whether a toPorts entry's DNS rules let every name pass: at
// least one entry is exactly {matchPattern: "*"}. DNS entries are
// alternatives, so one such entry is enough (Cilium pkg/policy/api/fqdn.go).
func dnsAny(portRule map[string]any) bool {
	rules, _ := portRule[fieldRules].(map[string]any)
	list, _ := rules["dns"].([]any)
	for _, e := range list {
		m, isMap := e.(map[string]any)
		if isMap && len(m) == 1 && m["matchPattern"] == "*" {
			return true
		}
	}
	return false
}
