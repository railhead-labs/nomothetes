package selector

import (
	"strconv"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

func helmConfig() nomoinfo.CiliumConfig {
	return nomoinfo.CiliumConfig{
		EnableNonDefaultDenyPolicies: "true",
		EnablePolicy:                 "default",
		PolicyDefaultLocalCluster:    "true",
		ClusterName:                  "c1",
	}
}

func codes(fs []findings.Finding) []findings.Code {
	var out []findings.Code
	for _, f := range fs {
		out = append(out, f.Code)
	}
	return out
}

func TestConfigFromInfoHelmDefaults(t *testing.T) {
	cfg, fs := ConfigFromInfo(helmConfig(), 20)
	if len(fs) != 0 {
		t.Fatalf("findings = %v", codes(fs))
	}
	want := Config{ClusterName: "c1", PolicyDefaultLocalCluster: true, NonDefaultDenyPolicies: true,
		EnablePolicy: "default", K8sNetworkPolicy: true, K8sClusterNetworkPolicy: false}
	if cfg != want {
		t.Fatalf("cfg = %+v, want %+v", cfg, want)
	}
}

func TestConfigFromInfoAbsentKeys(t *testing.T) {
	c := helmConfig()
	c.ClusterName, c.PolicyDefaultLocalCluster = "", ""
	for minor, wantLocal := range map[int]bool{18: false, 19: true, 20: true, 0: true} {
		cfg, fs := ConfigFromInfo(c, minor)
		if len(fs) != 0 || cfg.ClusterName != "default" || cfg.PolicyDefaultLocalCluster != wantLocal {
			t.Errorf("minor %d: cfg = %+v, findings %v", minor, cfg, codes(fs))
		}
	}
	c.EnableK8sNetworkPolicy, c.EnableK8sClusterNetworkPolicy = "false", "true"
	cfg, _ := ConfigFromInfo(c, 20)
	if cfg.K8sNetworkPolicy || !cfg.K8sClusterNetworkPolicy {
		t.Fatalf("explicit values must win: %+v", cfg)
	}
}

func TestConfigFromInfoCannotEvaluate(t *testing.T) {
	cases := []struct {
		name string
		edit func(*nomoinfo.CiliumConfig)
		want findings.Code
	}{
		{"enforcement always", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "always" }, findings.EVAL003},
		{"enforcement never", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "never" }, findings.EVAL003},
		{"enforcement absent", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "" }, findings.EVAL004},
		{"enforcement garbage", func(c *nomoinfo.CiliumConfig) { c.EnablePolicy = "sometimes" }, findings.EVAL004},
		{"non-default-deny absent", func(c *nomoinfo.CiliumConfig) { c.EnableNonDefaultDenyPolicies = "" }, findings.EVAL004},
		// The agent stops at startup on these (validateConfigMapFlag for a
		// bool flag, ValidateClusterName for cluster-name).
		{"local-cluster garbage", func(c *nomoinfo.CiliumConfig) { c.PolicyDefaultLocalCluster = "yes" }, findings.EVAL004},
		{"local-cluster blank", func(c *nomoinfo.CiliumConfig) { c.PolicyDefaultLocalCluster = "  " }, findings.EVAL004},
		{"k8s-networkpolicy garbage", func(c *nomoinfo.CiliumConfig) { c.EnableK8sNetworkPolicy = "on" }, findings.EVAL004},
		{"k8s-cluster-network-policy garbage", func(c *nomoinfo.CiliumConfig) { c.EnableK8sClusterNetworkPolicy = "enabled" }, findings.EVAL004},
		{"cluster-name uppercase", func(c *nomoinfo.CiliumConfig) { c.ClusterName = "C1" }, findings.EVAL004},
		{"cluster-name underscore", func(c *nomoinfo.CiliumConfig) { c.ClusterName = "my_cluster" }, findings.EVAL004},
		{"cluster-name leading dash", func(c *nomoinfo.CiliumConfig) { c.ClusterName = "-c1" }, findings.EVAL004},
		{"cluster-name too long", func(c *nomoinfo.CiliumConfig) { c.ClusterName = strings.Repeat("a", 33) }, findings.EVAL004},
		{"cluster-name blank", func(c *nomoinfo.CiliumConfig) { c.ClusterName = "   " }, findings.EVAL004},
	}
	for _, c := range cases {
		info := helmConfig()
		c.edit(&info)
		_, fs := ConfigFromInfo(info, 20)
		if len(fs) != 1 || fs[0].Code != c.want || fs[0].Severity != findings.Inconclusive {
			t.Errorf("%s: findings = %v, want [%s]", c.name, codes(fs), c.want)
		}
	}
}

func TestConfigFromInfoNonDefaultDenyFalseIsEvaluable(t *testing.T) {
	c := helmConfig()
	c.EnableNonDefaultDenyPolicies = "false"
	cfg, fs := ConfigFromInfo(c, 20)
	if len(fs) != 0 || cfg.NonDefaultDenyPolicies {
		t.Fatalf("cfg = %+v, findings %v; want evaluable with NonDefaultDenyPolicies false", cfg, codes(fs))
	}
}

// Cilium trims every cilium-config value (ReadDirConfig, bytes.TrimSpace) and
// lowercases enable-policy (DaemonConfig.Populate, strings.ToLower). Its
// booleans go through strconv.ParseBool (validateConfigMapFlag and viper
// GetBool via cast.ToBoolE, and the hive config decoder for
// policy-default-local-cluster).
func TestConfigFromInfoNormalisesValues(t *testing.T) {
	c := helmConfig()
	c.EnablePolicy = " Default\n"
	c.ClusterName = "  c1 \n"
	c.EnableNonDefaultDenyPolicies = " True "
	c.PolicyDefaultLocalCluster = " FALSE\n"
	c.EnableK8sNetworkPolicy = " 0 "
	cfg, fs := ConfigFromInfo(c, 20)
	want := Config{ClusterName: "c1", PolicyDefaultLocalCluster: false, NonDefaultDenyPolicies: true,
		EnablePolicy: "default", K8sNetworkPolicy: false}
	if len(fs) != 0 || cfg != want {
		t.Fatalf("cfg = %+v, findings %v; want %+v", cfg, codes(fs), want)
	}

	c = helmConfig()
	c.EnablePolicy = " NEVER "
	if _, fs := ConfigFromInfo(c, 20); len(fs) != 1 || fs[0].Code != findings.EVAL003 || fs[0].Observed.Detail != "cilium-config enable-policy is never" {
		t.Fatalf("findings = %+v, want EVAL-003 for never", fs)
	}

	c = helmConfig()
	c.ClusterName = " " + strings.Repeat("a", 32) + "\n"
	if cfg, fs := ConfigFromInfo(c, 20); len(fs) != 0 || cfg.ClusterName != strings.Repeat("a", 32) {
		t.Fatalf("a padded 32-character cluster-name is valid: cfg = %+v, findings %v", cfg, codes(fs))
	}

	// An explicit policy-default-local-cluster beats the minor's default.
	for minor, raw := range map[int]string{18: " true ", 19: "False", 20: " 0"} {
		c = helmConfig()
		c.PolicyDefaultLocalCluster = raw
		want, _ := strconv.ParseBool(strings.TrimSpace(raw))
		if cfg, _ := ConfigFromInfo(c, minor); cfg.PolicyDefaultLocalCluster != want {
			t.Errorf("minor %d, policy-default-local-cluster %q: got %v, want %v", minor, raw, cfg.PolicyDefaultLocalCluster, want)
		}
	}
}

// Every supported minor has the policy-default-local-cluster flag and refuses
// an unparseable value. Only 1.20 has enable-k8s-cluster-network-policy
// (pkg/option/config.go at 1.20.5): 1.18 and 1.19 ignore the key, so a bad
// value there stops nothing. An unknown minor (0) is read as the newest.
func TestConfigFromInfoRefusedBoolsByMinor(t *testing.T) {
	for _, minor := range []int{18, 19, 20, 0} {
		c := helmConfig()
		c.PolicyDefaultLocalCluster = "on"
		if _, fs := ConfigFromInfo(c, minor); len(fs) != 1 || fs[0].Code != findings.EVAL004 ||
			fs[0].Observed.Detail != `cilium-config policy-default-local-cluster is "on"` {
			t.Errorf("minor %d, policy-default-local-cluster on: findings = %+v, want one EVAL-004", minor, fs)
		}

		c = helmConfig()
		c.EnableK8sClusterNetworkPolicy = "yes"
		cfg, fs := ConfigFromInfo(c, minor)
		if minor == 18 || minor == 19 {
			if len(fs) != 0 || cfg.K8sClusterNetworkPolicy {
				t.Errorf("minor %d ignores enable-k8s-cluster-network-policy: cfg = %+v, findings %v", minor, cfg, codes(fs))
			}
		} else if len(fs) != 1 || fs[0].Code != findings.EVAL004 {
			t.Errorf("minor %d, enable-k8s-cluster-network-policy yes: findings = %v, want [EVAL-004]", minor, codes(fs))
		}
	}
}
