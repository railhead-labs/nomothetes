package selector

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// defaultClusterName is cilium-agent's default cluster-name.
const defaultClusterName = "default"

// clusterNameMaxLength and clusterNameRE are the agent's cluster-name rule
// (pkg/clustermesh/types/types.go clusterNameMaxLength, clusterNameRegexStr
// and ValidateClusterName, the same at 1.18.17, 1.19.11 and 1.20.5).
const clusterNameMaxLength = 32

var clusterNameRE = regexp.MustCompile(`^([a-z0-9][-a-z0-9]*)?[a-z0-9]$`)

// validClusterName reports whether the agent's ValidateClusterName accepts
// name: not empty, at most 32 characters, lowercase alphanumerics and '-',
// starting and ending with an alphanumeric.
func validClusterName(name string) bool {
	return name != "" && len(name) <= clusterNameMaxLength && clusterNameRE.MatchString(name)
}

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
//
// Values are read as the agent reads them at Cilium 1.18.17, 1.19.11 and
// 1.20.5, and a value that stops the agent at startup is EVAL-004 too:
//   - every cilium-config value is trimmed (pkg/option/config.go
//     ReadDirConfig, bytes.TrimSpace);
//   - enable-policy is lowercased (DaemonConfig.Populate, strings.ToLower);
//   - enable-non-default-deny-policies, enable-k8s-networkpolicy and
//     policy-default-local-cluster are bool flags of the agent on every minor,
//     and enable-k8s-cluster-network-policy is one from 1.20 (pkg/option
//     defines it only in 1.20.5). InitConfig checks the cilium-config value
//     of each bool flag with validateConfigMapFlag (spf13/cast ToBoolE, which
//     is strconv.ParseBool for a string, so "True", "1" and "F" count) and
//     stops the agent on an error ("Incorrect config-map flag value"). The
//     agent then reads the value with viper's GetBool (DaemonConfig.Populate),
//     or policy-default-local-cluster through the hive config decoder
//     (cell.Config, weakly typed: strconv.ParseBool, and an error for a
//     non-empty value it rejects). nomoinfo.ParseBool trims and parses the
//     same way. 1.18 and 1.19 have no enable-k8s-cluster-network-policy flag
//     (validateConfigMap skips a key with no flag), so they ignore that key
//     whatever its value;
//   - cluster-name is read with GetString (DaemonConfig.Populate) and not
//     lowercased. DaemonConfig.Validate (ClusterInfo.Validate, validateName)
//     refuses a name that ValidateClusterName rejects, and daemon/cmd/root.go
//     stops the agent ("invalid daemon configuration").
//
// nomothetes-info cannot tell a key set to "" from an absent one, so "" reads
// as absent, although the agent refuses an empty bool or cluster-name. A
// value of only spaces is present, empty after trimming, and refused. The
// agent also refuses cluster-name "default" with a non-zero cluster-id
// (validateName); nomothetes-info does not carry cluster-id, so that refusal
// is not modelled.
func ConfigFromInfo(c nomoinfo.CiliumConfig, ciliumMinor int) (Config, []findings.Finding) {
	var fs []findings.Finding
	unknown := func(key, raw string) {
		fs = append(fs, findings.New(findings.EVAL004, findings.Observed{Detail: fmt.Sprintf("cilium-config %s is %q", key, raw)}))
	}
	// optional reads a bool key that has a default: absent keeps it, a value
	// the agent refuses at startup is EVAL-004.
	optional := func(key, raw string, dst *bool) {
		if raw == "" {
			return
		}
		if v, ok := nomoinfo.ParseBool(raw); ok {
			*dst = v
		} else {
			unknown(key, raw)
		}
	}
	enablePolicy := strings.ToLower(strings.TrimSpace(c.EnablePolicy))
	cfg := Config{
		ClusterName:               defaultClusterName,
		PolicyDefaultLocalCluster: ciliumMinor == 0 || ciliumMinor >= 19,
		EnablePolicy:              enablePolicy,
		K8sNetworkPolicy:          true,
	}
	switch enablePolicy {
	case "default":
	case "always", "never":
		fs = append(fs, findings.New(findings.EVAL003, findings.Observed{Detail: "cilium-config enable-policy is " + enablePolicy}))
	default:
		unknown("enable-policy", c.EnablePolicy)
	}
	if v, ok := nomoinfo.ParseBool(c.EnableNonDefaultDenyPolicies); ok {
		cfg.NonDefaultDenyPolicies = v
	} else {
		unknown("enable-non-default-deny-policies", c.EnableNonDefaultDenyPolicies)
	}
	if c.ClusterName != "" {
		cfg.ClusterName = strings.TrimSpace(c.ClusterName)
		if !validClusterName(cfg.ClusterName) {
			unknown("cluster-name", c.ClusterName)
		}
	}
	optional("policy-default-local-cluster", c.PolicyDefaultLocalCluster, &cfg.PolicyDefaultLocalCluster)
	optional("enable-k8s-networkpolicy", c.EnableK8sNetworkPolicy, &cfg.K8sNetworkPolicy)
	if ciliumMinor == 0 || ciliumMinor >= 20 {
		optional("enable-k8s-cluster-network-policy", c.EnableK8sClusterNetworkPolicy, &cfg.K8sClusterNetworkPolicy)
	}
	return cfg, fs
}
