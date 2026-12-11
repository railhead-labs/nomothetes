package classify

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/internal/canon"
)

var sides = [2]string{"ingress", "egress"}

// knownRuleKeys are compared field by field. description and log do not change
// enforcement and are ignored. Every other key is compared whole.
var knownRuleKeys = []string{
	"endpointSelector", "nodeSelector", "ingress", "ingressDeny", "egress", "egressDeny",
	"enableDefaultDeny", "description", "log",
}

// restrictiveKeys are allow-rule fields that restrict other rules of the same
// endpoints, so the allow rules are no longer a plain union. fromRequires and
// toRequires (deprecated, still accepted by Cilium 1.18) apply to every rule
// that selects the endpoint (Cilium 1.18 language.rst). An authentication
// requirement wins when allow entries merge (MapStateEntry.Merge), so it also
// applies to traffic another rule already allows.
var restrictiveKeys = []string{"fromRequires", "toRequires", "authentication"}

// rule is one Cilium rule (spec, or one entry of specs) in canonical form.
type rule struct {
	endpointSelector *selectorReqs
	nodeSelector     *selectorReqs
	allow            [2][]string // canonical JSON of each allow rule, by side
	allowL7          [2][]string // the subset of allow that carries L7
	allowRestrict    [2][]string // the subset of allow with a restrictiveKeys field
	deny             [2][]string
	defaultDeny      [2]*bool // enableDefaultDeny.ingress and .egress
	rest             string   // canonical JSON of every other key
}

// selectorReqs is a label selector as a sorted set of canonical requirements.
type selectorReqs struct {
	reqs []string
}

// parseRules returns spec followed by every entry of specs. A field the parser
// reads counts as absent when it is a JSON null: no field of the Cilium policy
// schemas is nullable, so the API server prunes such nulls before validating
// (PruneNonNullableNullsWithoutDefaults) and Cilium never sees them.
func parseRules(u *unstructured.Unstructured) ([]rule, error) {
	var raw []map[string]any
	if s, ok := u.Object["spec"]; ok && s != nil {
		m, ok := s.(map[string]any)
		if !ok {
			return nil, errors.New("spec is not an object")
		}
		raw = append(raw, m)
	}
	if s, ok := u.Object["specs"]; ok && s != nil {
		list, ok := s.([]any)
		if !ok {
			return nil, errors.New("specs is not a list")
		}
		for _, e := range list {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, errors.New("specs entry is not an object")
			}
			raw = append(raw, m)
		}
	}
	if len(raw) == 0 {
		return nil, errors.New("neither spec nor specs is set")
	}
	out := make([]rule, 0, len(raw))
	for _, m := range raw {
		r, err := parseRule(m)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func parseRule(m map[string]any) (rule, error) {
	var r rule
	var err error
	if r.endpointSelector, err = parseSelector(m, "endpointSelector"); err != nil {
		return r, err
	}
	if r.nodeSelector, err = parseSelector(m, "nodeSelector"); err != nil {
		return r, err
	}
	for i, side := range sides {
		if r.allow[i], r.allowL7[i], r.allowRestrict[i], err = parseList(m, side); err != nil {
			return r, err
		}
		if r.deny[i], _, _, err = parseList(m, side+"Deny"); err != nil {
			return r, err
		}
	}
	if v, ok := m["enableDefaultDeny"]; ok && v != nil {
		edd, ok := v.(map[string]any)
		if !ok {
			return r, errors.New("enableDefaultDeny is not an object")
		}
		for i, side := range sides {
			if b, ok := edd[side]; ok && b != nil {
				bv, ok := b.(bool)
				if !ok {
					return r, fmt.Errorf("enableDefaultDeny.%s is not a boolean", side)
				}
				r.defaultDeny[i] = &bv
			}
		}
	}
	rest := map[string]any{}
	for k, v := range m {
		if !slices.Contains(knownRuleKeys, k) {
			rest[k] = v
		}
	}
	b, err := canon.JSON(rest)
	if err != nil {
		return r, err
	}
	r.rest = string(b)
	return r, nil
}

// parseList returns the canonical JSON of every rule in m[key], the subset
// that carries L7, and the subset with a restrictiveKeys field.
func parseList(m map[string]any, key string) (all, l7, restrict []string, err error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil, nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, nil, nil, fmt.Errorf("%s is not a list", key)
	}
	for _, e := range list {
		item, ok := e.(map[string]any)
		if !ok {
			return nil, nil, nil, fmt.Errorf("%s entry is not an object", key)
		}
		b, err := canon.JSON(item)
		if err != nil {
			return nil, nil, nil, err
		}
		all = append(all, string(b))
		hasL7, err := carriesL7(item)
		if err != nil {
			return nil, nil, nil, err
		}
		if hasL7 {
			l7 = append(l7, string(b))
		}
		for _, k := range restrictiveKeys {
			if nonEmpty(item[k]) {
				restrict = append(restrict, string(b))
				break
			}
		}
	}
	return all, l7, restrict, nil
}

// carriesL7 reports whether an allow rule has any toPorts entry with L7 rules,
// SNI server names, a listener or TLS contexts. All of these send traffic
// through the proxy, which policy verdicts cannot measure.
func carriesL7(item map[string]any) (bool, error) {
	v, ok := item["toPorts"]
	if !ok || v == nil {
		return false, nil
	}
	list, ok := v.([]any)
	if !ok {
		return false, errors.New("toPorts is not a list")
	}
	for _, e := range list {
		pr, ok := e.(map[string]any)
		if !ok {
			return false, errors.New("toPorts entry is not an object")
		}
		if rules, ok := pr["rules"].(map[string]any); ok {
			for _, rv := range rules {
				if nonEmpty(rv) {
					return true, nil
				}
			}
		}
		for _, k := range []string{"serverNames", "listener", "terminatingTLS", "originatingTLS"} {
			if nonEmpty(pr[k]) {
				return true, nil
			}
		}
	}
	return false, nil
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

// parseSelector reads a label selector. An absent key gives nil.
func parseSelector(m map[string]any, key string) (*selectorReqs, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil
	}
	sel, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s is not an object", key)
	}
	s := &selectorReqs{reqs: []string{}}
	for k, val := range sel {
		if val == nil {
			continue // pruned by the API server, like every null
		}
		switch k {
		case "matchLabels":
			labels, ok := val.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s.matchLabels is not an object", key)
			}
			for lk, lv := range labels {
				if lv == nil {
					continue
				}
				str, ok := lv.(string)
				if !ok {
					return nil, fmt.Errorf("%s.matchLabels.%s is not a string", key, lk)
				}
				s.reqs = append(s.reqs, requirement(lk, "In", []string{str}))
			}
		case "matchExpressions":
			exprs, ok := val.([]any)
			if !ok {
				return nil, fmt.Errorf("%s.matchExpressions is not a list", key)
			}
			for _, e := range exprs {
				req, err := parseExpression(e)
				if err != nil {
					return nil, fmt.Errorf("%s.matchExpressions: %w", key, err)
				}
				s.reqs = append(s.reqs, req)
			}
		default:
			// Unknown selector field: compare it whole.
			b, err := canon.JSON(map[string]any{k: val})
			if err != nil {
				return nil, err
			}
			s.reqs = append(s.reqs, "raw\x00"+string(b))
		}
	}
	slices.Sort(s.reqs)
	s.reqs = slices.Compact(s.reqs)
	return s, nil
}

func parseExpression(e any) (string, error) {
	m, ok := e.(map[string]any)
	if !ok {
		return "", errors.New("entry is not an object")
	}
	key, ok1 := m["key"].(string)
	op, ok2 := m["operator"].(string)
	if !ok1 || !ok2 {
		return "", errors.New("key and operator must be strings")
	}
	var values []string
	if v, ok := m["values"]; ok && v != nil {
		list, ok := v.([]any)
		if !ok {
			return "", errors.New("values is not a list")
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok {
				return "", errors.New("values entry is not a string")
			}
			values = append(values, s)
		}
	}
	for k := range m {
		if k != "key" && k != "operator" && k != "values" {
			return "", fmt.Errorf("unknown field %q", k)
		}
	}
	return requirement(key, op, values), nil
}

func requirement(key, op string, values []string) string {
	v := slices.Clone(values)
	slices.Sort(v)
	v = slices.Compact(v)
	return key + "\x00" + op + "\x00" + strings.Join(v, "\x00")
}

// hasDenyOrL7 reports whether any rule holds deny rules or L7 allow rules.
func hasDenyOrL7(rules []rule) bool {
	for _, r := range rules {
		for i := range sides {
			if len(r.deny[i]) > 0 || len(r.allowL7[i]) > 0 {
				return true
			}
		}
	}
	return false
}
