package selector

import (
	"slices"
	"strings"
)

// Normalised label keys and prefixes that Cilium's selector scoping uses
// (pkg/k8s/apis/cilium.io/utils/utils.go).
const (
	keyPodNamespace    = "k8s:io.kubernetes.pod.namespace"
	keyPodNamespaceAny = "any:io.kubernetes.pod.namespace"
	prefixNSLabels     = "k8s:io.cilium.k8s.namespace.labels."
	prefixNSLabelsAny  = "any:io.cilium.k8s.namespace.labels."
	keyCluster         = "k8s:io.cilium.k8s.policy.cluster"
	keyClusterAny      = "any:io.cilium.k8s.policy.cluster"
	prefixReserved     = "reserved:"
	keyInit            = "reserved:init"
)

// subjectSelector returns a CNP or CCNP endpointSelector as Cilium enforces it
// (ParseToCiliumRule). A CNP selector always gets
// k8s:io.kubernetes.pod.namespace=<policyNamespace>; that replaces a
// matchLabels entry with the same key, and any other namespace requirement
// stays and is ANDed. A CCNP selector (policyNamespace "") is used as written.
func subjectSelector(raw map[string]any, policyNamespace string) (endpointSelector, error) {
	es, err := parseSelector(raw, sourceAny)
	if err != nil {
		return es, err
	}
	if policyNamespace != "" {
		es.addMatch(keyPodNamespace, policyNamespace)
	}
	return es, nil
}

// peerSelector returns a fromEndpoints or toEndpoints selector as Cilium
// enforces it (getEndpointSelector):
//   - a selector with any reserved: key is used as written;
//   - without a namespace key, a CNP peer gets the policy's namespace, unless
//     it selects on namespace labels; a CCNP peer must have a namespace label,
//     unless the rule's subject selects reserved:init endpoints;
//   - without a cluster key, the peer gets the policy cluster (Config.policyCluster).
func peerSelector(raw map[string]any, policyNamespace string, cfg Config, subjectMatchesInit bool) (endpointSelector, error) {
	es, err := parseSelector(raw, sourceAny)
	if err != nil {
		return es, err
	}
	if es.hasKeyPrefix(prefixReserved) {
		return es, nil
	}
	if !es.hasKey(keyPodNamespace) && !es.hasKey(keyPodNamespaceAny) {
		switch {
		case policyNamespace == "":
			if !subjectMatchesInit {
				es.addExists(keyPodNamespace)
			}
		case !es.hasKeyPrefix(prefixNSLabels) && !es.hasKeyPrefix(prefixNSLabelsAny):
			es.addMatch(keyPodNamespace, policyNamespace)
		}
	}
	if c := cfg.policyCluster(); c != "" && !es.hasKey(keyCluster) && !es.hasKey(keyClusterAny) {
		es.addMatch(keyCluster, c)
	}
	return es, nil
}

// networkPolicySubject returns a Kubernetes NetworkPolicy podSelector as
// Cilium enforces it (parsePodSelector): keys without a source get "k8s", and
// the policy's namespace is always added.
func networkPolicySubject(raw map[string]any, namespace string) (endpointSelector, error) {
	es, err := parseSelector(raw, sourceK8s)
	if err != nil {
		return es, err
	}
	es.addMatch(keyPodNamespace, namespace)
	return es, nil
}

// policyCluster is the cluster Cilium adds to peer selectors: the cluster name
// when policy-default-local-cluster is true, otherwise "" (any cluster).
func (c Config) policyCluster() string {
	if !c.PolicyDefaultLocalCluster {
		return ""
	}
	return c.ClusterName
}

// hasKey reports whether s has a requirement on key (Cilium's EndpointSelector.HasKey).
func (s endpointSelector) hasKey(key string) bool {
	if _, ok := s.matchLabels[key]; ok {
		return true
	}
	return slices.ContainsFunc(s.exprs, func(r requirement) bool { return r.key == key })
}

// hasKeyPrefix reports whether any requirement key of s starts with prefix.
func (s endpointSelector) hasKeyPrefix(prefix string) bool {
	for k := range s.matchLabels {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return slices.ContainsFunc(s.exprs, func(r requirement) bool { return strings.HasPrefix(r.key, prefix) })
}

// addMatch sets matchLabels[key] = value, replacing an entry with the same key.
func (s *endpointSelector) addMatch(key, value string) {
	if s.matchLabels == nil {
		s.matchLabels = map[string]string{}
	}
	s.matchLabels[key] = value
}

// addExists adds an Exists requirement on key.
func (s *endpointSelector) addExists(key string) {
	s.exprs = append(s.exprs, requirement{key: key, op: opExists})
}
