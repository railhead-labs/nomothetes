package selector

import (
	"fmt"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// defaultClusterName is cilium-agent's default cluster-name.
const defaultClusterName = "default"

// ConfigFromInfo builds Config from nomothetes-info, applying Cilium's
// defaults for absent keys:
//   - cluster-name: "default";
//   - policy-default-local-cluster: false on 1.18, true from 1.19 (and for an
//     unknown minor, 0);
//   - enable-k8s-networkpolicy: true (the agent and Helm default);
//   - enable-k8s-cluster-network-policy: false (Helm writes it only when true).
//
// Helm always writes enable-policy and enable-non-default-deny-policies, so an
// absent or unparseable value means the configuration is unknown: EVAL-004.
// enable-policy "always" or "never" gives EVAL-003, because default-deny then
// does not follow the policies.
func ConfigFromInfo(c nomoinfo.CiliumConfig, ciliumMinor int) (Config, []findings.Finding) {
	var fs []findings.Finding
	unknown := func(key, raw string) {
		fs = append(fs, findings.New(findings.EVAL004, findings.Observed{Detail: fmt.Sprintf("cilium-config %s is %q", key, raw)}))
	}
	cfg := Config{
		ClusterName:               c.ClusterName,
		PolicyDefaultLocalCluster: ciliumMinor == 0 || ciliumMinor >= 19,
		EnablePolicy:              c.EnablePolicy,
		K8sNetworkPolicy:          true,
	}
	if cfg.ClusterName == "" {
		cfg.ClusterName = defaultClusterName
	}
	switch c.EnablePolicy {
	case "default":
	case "always", "never":
		fs = append(fs, findings.New(findings.EVAL003, findings.Observed{Detail: "cilium-config enable-policy is " + c.EnablePolicy}))
	default:
		unknown("enable-policy", c.EnablePolicy)
	}
	if v, ok := nomoinfo.ParseBool(c.EnableNonDefaultDenyPolicies); ok {
		cfg.NonDefaultDenyPolicies = v
	} else {
		unknown("enable-non-default-deny-policies", c.EnableNonDefaultDenyPolicies)
	}
	if v, ok := nomoinfo.ParseBool(c.PolicyDefaultLocalCluster); ok {
		cfg.PolicyDefaultLocalCluster = v
	}
	if v, ok := nomoinfo.ParseBool(c.EnableK8sNetworkPolicy); ok {
		cfg.K8sNetworkPolicy = v
	}
	if v, ok := nomoinfo.ParseBool(c.EnableK8sClusterNetworkPolicy); ok {
		cfg.K8sClusterNetworkPolicy = v
	}
	return cfg, fs
}
