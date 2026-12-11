package admission

import (
	"slices"
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// Fixed ProtectedNamespace messages.
const (
	msgNamespaceProtected = "the namespace is protected (protectedNamespaces); set policy.nomothetes.io/allow-protected: \"true\", which needs the nomothetes-protected-override role"
	msgSelectorProtected  = "a selector can match a protected namespace, or cannot be proven not to; set policy.nomothetes.io/allow-protected: \"true\", which needs the nomothetes-protected-override role"
	msgOverridden         = "targets a protected namespace; allowed by policy.nomothetes.io/allow-protected"
)

// namespaceKeys are the endpoint label keys that name a pod's namespace, with
// and without a Cilium source prefix.
var namespaceKeys = []string{"k8s:io.kubernetes.pod.namespace", "io.kubernetes.pod.namespace", "any:io.kubernetes.pod.namespace"}

// namespaceExtendedKeys are the Cilium extended keys (source "." key) that
// namespaceKeys map to.
var namespaceExtendedKeys = []string{"k8s.io.kubernetes.pod.namespace", "any.io.kubernetes.pod.namespace"}

// ciliumExtendedKey mirrors Cilium's labels.GetExtendedKeyFrom, which
// EndpointSelector applies to every selector key: the source is the text
// before the first ':' ("any" when there is none or it is empty), and the key
// ends at its first '='. Cilium also maps keys starting with '$' or
// "reserved." to the reserved source; this mirror does not, but neither form
// can map to a namespaceExtendedKeys entry in either function.
func ciliumExtendedKey(k string) string {
	src, key, found := strings.Cut(k, ":")
	if !found {
		src, key = "", k
	}
	if src == "" {
		src = "any"
	}
	key, _, _ = strings.Cut(key, "=")
	return src + "." + key
}

// CheckProtected decides ProtectedNamespace for p and its rendered children.
// An MP is protected when its namespace is in cfg.ProtectedSet(). A CMP is
// protected unless every subject selector of every rendered child provably
// excludes all protected namespaces: one requirement on the pod-namespace
// label must be an equality or In with no protected value, or a NotIn that
// lists every protected namespace. matchLabels keys that Cilium collapses into
// one requirement must all be safe. A nodeSelector, an empty selector, a nil
// rendered result or anything unparseable counts as a match.
func CheckProtected(p v1alpha1.PolicyObject, rendered *render.Result, cfg *opconfig.Config) ProtectedDecision {
	protected := cfg.ProtectedSet()
	var isProtected bool
	msg := msgNamespaceProtected
	if !p.ClusterScoped() {
		isProtected = slices.Contains(protected, p.GetNamespace())
	} else {
		msg = msgSelectorProtected
		isProtected = !clusterChildrenSafe(rendered, protected)
	}
	if !isProtected {
		return ProtectedDecision{Protected: false, Allowed: true}
	}
	if p.GetAnnotations()[v1alpha1.AnnotationAllowProtected] == "true" {
		return ProtectedDecision{Protected: true, Allowed: true, Message: msgOverridden}
	}
	return ProtectedDecision{Protected: true, Allowed: false, Message: msg}
}

func clusterChildrenSafe(rendered *render.Result, protected []string) bool {
	if rendered == nil {
		return false
	}
	children := rendered.Children()
	if len(children) == 0 {
		return false
	}
	for _, c := range children {
		if c == nil || c.Object == nil {
			return false
		}
		var rules []any
		if spec, ok := c.Object.Object["spec"]; ok {
			rules = append(rules, spec)
		}
		if specs, ok := c.Object.Object["specs"].([]any); ok {
			rules = append(rules, specs...)
		}
		if len(rules) == 0 {
			return false
		}
		for _, r := range rules {
			if !ruleSafe(r, protected) {
				return false
			}
		}
	}
	return true
}

func ruleSafe(r any, protected []string) bool {
	rule, ok := r.(map[string]any)
	if !ok {
		return false
	}
	if _, ok := rule["nodeSelector"]; ok {
		return false
	}
	sel, ok := rule["endpointSelector"].(map[string]any)
	if !ok {
		return false
	}
	if ml, ok := sel["matchLabels"].(map[string]any); ok {
		// Cilium rewrites every matchLabels key to its extended key in one
		// map, so keys that collapse together leave one requirement whose
		// value depends on map order: every key in the group must be safe.
		for _, nk := range namespaceExtendedKeys {
			seen, safe := false, true
			for k, v := range ml {
				if ciliumExtendedKey(k) != nk {
					continue
				}
				seen = true
				s, isStr := v.(string)
				safe = safe && isStr && !slices.Contains(protected, s)
			}
			if seen && safe {
				return true
			}
		}
	}
	exprs, _ := sel["matchExpressions"].([]any)
	for _, e := range exprs {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		key, _ := m["key"].(string)
		if !slices.Contains(namespaceKeys, key) {
			continue
		}
		values := stringList(m["values"])
		switch m["operator"] {
		case "In":
			if len(values) > 0 && !slices.ContainsFunc(values, func(s string) bool { return slices.Contains(protected, s) }) {
				return true
			}
		case "NotIn":
			if !slices.ContainsFunc(protected, func(s string) bool { return !slices.Contains(values, s) }) {
				return true
			}
		}
	}
	return false
}

func stringList(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, i := range items {
		if s, ok := i.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
