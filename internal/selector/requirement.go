package selector

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/api/validate/content"
)

// Operators of a Kubernetes label selector requirement.
const (
	opIn           = "In"
	opNotIn        = "NotIn"
	opExists       = "Exists"
	opDoesNotExist = "DoesNotExist"
)

// requirement is one selector requirement with a normalised key. A
// matchLabels entry becomes In with one value.
type requirement struct {
	key    string // "source:key"
	op     string
	values []string // sorted and unique
}

// String returns the Cilium form, for example "k8s:app In [api]".
func (r requirement) String() string {
	if r.op == opExists || r.op == opDoesNotExist {
		return r.key + " " + r.op
	}
	return r.key + " " + r.op + " [" + strings.Join(r.values, ",") + "]"
}

// matches reports whether ls meets r, as Cilium's types.MatchesRequirement does.
func (r requirement) matches(ls []label) bool {
	v, ok := lookup(ls, keyLabel(r.key))
	switch r.op {
	case opIn:
		return ok && slices.Contains(r.values, v)
	case opNotIn:
		return !ok || !slices.Contains(r.values, v)
	case opExists:
		return ok
	case opDoesNotExist:
		return !ok
	}
	return false
}

// matchAll reports whether ls meets every requirement. No requirements match everything.
func matchAll(reqs []requirement, ls []label) bool {
	for _, r := range reqs {
		if !r.matches(ls) {
			return false
		}
	}
	return true
}

// endpointSelector is a label selector whose keys all carry a source, as
// Cilium's api.EndpointSelector holds it after Sanitize.
type endpointSelector struct {
	matchLabels map[string]string // normalised key -> value
	exprs       []requirement
}

// requirements returns every requirement, sorted by key, then operator, then
// values, so String output is stable.
func (s endpointSelector) requirements() []requirement {
	out := make([]requirement, 0, len(s.matchLabels)+len(s.exprs))
	for _, k := range slices.Sorted(maps.Keys(s.matchLabels)) {
		out = append(out, requirement{key: k, op: opIn, values: []string{s.matchLabels[k]}})
	}
	out = append(out, s.exprs...)
	slices.SortStableFunc(out, func(a, b requirement) int {
		return cmp.Or(cmp.Compare(a.key, b.key), cmp.Compare(a.op, b.op), slices.Compare(a.values, b.values))
	})
	return out
}

var labelSourceRE = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// validKey applies Cilium 1.20's selector key rule (IsValidCiliumLabelKey in
// pkg/labels/validation.go): an optional alphanumeric source, one ':' at most,
// then a Kubernetes label key. nomo applies it on every Cilium minor, but 1.18
// and 1.19 check another form. Their EndpointSelector.Sanitize first rewrites
// the key to "<source>.<key>" (GetExtendedKeyFrom: a leading '$' or an
// unprefixed "reserved." means reserved, an empty source means any, anything
// from '=' on is dropped) and checks that with IsQualifiedName. So their agent
// accepts keys this refuses, such as "k-8s:app", "$host", "app=x" and ":app",
// and refuses keys this accepts: a key without a '/' whose source, '.' and
// name exceed 63 characters (a key of 60 to 63 characters with no source, or
// "k8s:" and 60 to 63 more), a key whose source, '.' and prefix exceed 253,
// and a key with a '/' whose source is not lowercase, such as
// "K8s:app.kubernetes.io/name" or "Reserved:x/y": the source becomes part of
// the '/' prefix, which IsQualifiedName requires to be a lowercase DNS-1123
// subdomain. The plan's Known limits record this gap.
func validKey(key string) error {
	parts := strings.Split(key, ":")
	labelKey := parts[0]
	switch len(parts) {
	case 1:
	case 2:
		if !labelSourceRE.MatchString(parts[0]) {
			return fmt.Errorf("label key %q: the source must be alphanumeric", key)
		}
		labelKey = parts[1]
	default:
		return fmt.Errorf("label key %q: only one ':' source separator is allowed", key)
	}
	if errs := content.IsLabelKey(labelKey); len(errs) > 0 {
		return fmt.Errorf("label key %q: %s", key, strings.Join(errs, "; "))
	}
	return nil
}

func validValue(key, value string) error {
	if errs := content.IsLabelValue(value); len(errs) > 0 {
		return fmt.Errorf("label value %q for key %q: %s", value, key, strings.Join(errs, "; "))
	}
	return nil
}

// parseSelector reads a Kubernetes LabelSelector from unstructured data and
// applies Cilium 1.20's validation (labels.ValidateLabelSelector) on every
// minor; validKey says where 1.18 and 1.19 judge keys differently. Keys without
// a source get defaultSource. A nil or empty selector selects everything.
func parseSelector(raw map[string]any, defaultSource string) (endpointSelector, error) {
	es := endpointSelector{matchLabels: map[string]string{}}
	for field := range raw {
		if field != "matchLabels" && field != "matchExpressions" {
			return es, fmt.Errorf("unknown selector field %q", field)
		}
	}
	if ml, ok := raw["matchLabels"]; ok && ml != nil {
		m, ok := ml.(map[string]any)
		if !ok {
			return es, fmt.Errorf("matchLabels must be a map")
		}
		for _, k := range slices.Sorted(maps.Keys(m)) {
			v, ok := m[k].(string)
			if !ok {
				return es, fmt.Errorf("matchLabels value for %q must be a string", k)
			}
			if err := validKey(k); err != nil {
				return es, err
			}
			if err := validValue(k, v); err != nil {
				return es, err
			}
			es.matchLabels[normaliseKey(k, defaultSource)] = v
		}
	}
	if me, ok := raw["matchExpressions"]; ok && me != nil {
		list, ok := me.([]any)
		if !ok {
			return es, fmt.Errorf("matchExpressions must be a list")
		}
		for i, item := range list {
			r, err := parseExpression(item, defaultSource)
			if err != nil {
				return es, fmt.Errorf("matchExpressions[%d]: %w", i, err)
			}
			es.exprs = append(es.exprs, r)
		}
	}
	return es, nil
}

func parseExpression(item any, defaultSource string) (requirement, error) {
	m, ok := item.(map[string]any)
	if !ok {
		return requirement{}, fmt.Errorf("must be a map")
	}
	key, _ := m["key"].(string)
	op, _ := m["operator"].(string)
	if err := validKey(key); err != nil {
		return requirement{}, err
	}
	var values []string
	if raw, ok := m["values"]; ok && raw != nil {
		list, ok := raw.([]any)
		if !ok {
			return requirement{}, fmt.Errorf("values must be a list")
		}
		for _, v := range list {
			s, ok := v.(string)
			if !ok {
				return requirement{}, fmt.Errorf("values must be strings")
			}
			if err := validValue(key, s); err != nil {
				return requirement{}, err
			}
			values = append(values, s)
		}
	}
	switch op {
	case opIn, opNotIn:
		if len(values) == 0 {
			return requirement{}, fmt.Errorf("operator %s needs values", op)
		}
	case opExists, opDoesNotExist:
		if len(values) > 0 {
			return requirement{}, fmt.Errorf("operator %s takes no values", op)
		}
	default:
		return requirement{}, fmt.Errorf("unknown operator %q", op)
	}
	slices.Sort(values)
	return requirement{key: normaliseKey(key, defaultSource), op: op, values: slices.Compact(values)}, nil
}
