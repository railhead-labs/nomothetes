package selector

import (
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
