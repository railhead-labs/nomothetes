package selector

import "strings"

// Cilium label sources that selector evaluation needs (Cilium pkg/labels).
const (
	sourceAny      = "any"
	sourceK8s      = "k8s"
	sourceReserved = "reserved"
	sourceUnspec   = "unspec"
)

// label is one Cilium label.
type label struct {
	source string
	key    string
	value  string
}

// splitSource splits s at its first ':'. Without a ':' the source is "".
func splitSource(s string) (source, rest string) {
	if i := strings.IndexByte(s, ':'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "", s
}

// parseLabel parses one CiliumEndpoint identity label, "source:key=value" or
// "source:key". A label without a source gets "unspec", as in Cilium's
// labels.ParseLabel.
func parseLabel(s string) label {
	src, rest := splitSource(s)
	if src == "" {
		src = sourceUnspec
	}
	key, value, _ := strings.Cut(rest, "=")
	return label{source: src, key: key, value: value}
}

// parseLabels parses identity labels, keeping their order.
func parseLabels(ss []string) []label {
	out := make([]label, len(ss))
	for i, s := range ss {
		out[i] = parseLabel(s)
	}
	return out
}

// normaliseKey returns a selector key as "source:key". A key without a source
// gets defaultSource: "any" for Cilium policies (EndpointSelector.Sanitize)
// and "k8s" for Kubernetes NetworkPolicy.
func normaliseKey(key, defaultSource string) string {
	if src, rest := splitSource(key); src != "" {
		return src + ":" + rest
	}
	return defaultSource + ":" + key
}

// keyLabel returns the label a normalised selector key looks up. An explicit
// "unspec" source selects like "any", as in Cilium's labels.ParseSelectLabel.
func keyLabel(normalised string) label {
	src, key := splitSource(normalised)
	if src == sourceUnspec {
		src = sourceAny
	}
	return label{source: src, key: key}
}

// lookup returns the value of the first label in ls whose key matches k. A
// key with source "any" matches every source; otherwise the sources must be
// equal. This is Cilium's LabelArray.LookupLabel without CIDR matching, which
// CiliumEndpoint labels never need.
func lookup(ls []label, k label) (string, bool) {
	for _, l := range ls {
		if l.key == k.key && (k.source == sourceAny || l.source == k.source) {
			return l.value, true
		}
	}
	return "", false
}
