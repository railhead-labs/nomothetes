// Package opconfig is the operator's configuration file. The chart renders it
// from Helm values into ConfigMap nomothetes-config (key config.yaml), mounted
// at DefaultPath. Field names match the chart values of design §12.
package opconfig

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
)

const (
	// DefaultPath is where the chart mounts the file (operator flag --config).
	DefaultPath = "/etc/nomothetes/config.yaml"
	// ConfigMapName and ConfigMapKey hold the file in the operator namespace.
	ConfigMapName = "nomothetes-config"
	ConfigMapKey  = "config.yaml"
)

// Kinds enables kind families (chart value kinds.*). Cluster-scoped families are opt-in.
type Kinds struct {
	CiliumNamespaced    bool `json:"ciliumNamespaced"`
	CiliumClusterwide   bool `json:"ciliumClusterwide"`
	TetragonNamespaced  bool `json:"tetragonNamespaced"`
	TetragonClusterwide bool `json:"tetragonClusterwide"`
	GatewayRoutes       bool `json:"gatewayRoutes"`
}

// Enabled reports whether family f is enabled.
func (k Kinds) Enabled(f kinds.Family) bool {
	switch f {
	case kinds.FamilyCiliumNamespaced:
		return k.CiliumNamespaced
	case kinds.FamilyCiliumClusterwide:
		return k.CiliumClusterwide
	case kinds.FamilyTetragonNamespaced:
		return k.TetragonNamespaced
	case kinds.FamilyTetragonClusterwide:
		return k.TetragonClusterwide
	case kinds.FamilyGatewayRoutes:
		return k.GatewayRoutes
	}
	return false
}

// EnabledFamilies lists the enabled families in a fixed order.
func (k Kinds) EnabledFamilies() []kinds.Family {
	var out []kinds.Family
	for _, f := range []kinds.Family{kinds.FamilyCiliumNamespaced, kinds.FamilyCiliumClusterwide,
		kinds.FamilyTetragonNamespaced, kinds.FamilyTetragonClusterwide, kinds.FamilyGatewayRoutes} {
		if k.Enabled(f) {
			out = append(out, f)
		}
	}
	return out
}

// AdmissionPolicy configures the three VAPs (chart value admissionPolicy.*).
type AdmissionPolicy struct {
	// Enabled makes the chart install the VAPs and bindings.
	Enabled bool `json:"enabled"`
	// Required makes the operator refuse to write (GuardMissing) unless the VAPs match.
	Required bool `json:"required"`
	// GitOpsAppliers are usernames exempt from the applied-by check; their trail is Git.
	GitOpsAppliers []string `json:"gitopsAppliers"`
	// SystemDeleters are usernames (garbage collector, namespace controller) the
	// children-guard admits for DELETE and for UPDATEs that change only ownerReferences.
	SystemDeleters []string `json:"systemDeleters"`
	// BreakGlassGroups are groups the children-guard exempts.
	BreakGlassGroups []string `json:"breakGlassGroups"`
}

// Cilium locates Cilium (chart value cilium.namespace).
type Cilium struct {
	Namespace string `json:"namespace"`
}

// Reconcile holds operator timings. They are not chart values; tests shorten them.
type Reconcile struct {
	Resync                metav1.Duration `json:"resync"`
	ProbeTimeout          metav1.Duration `json:"probeTimeout"`
	ProbeMaxAge           metav1.Duration `json:"probeMaxAge"`
	DriftFightCorrections int32           `json:"driftFightCorrections"`
}

// Config is the whole operator configuration.
type Config struct {
	Namespace           string          `json:"namespace"`
	Kinds               Kinds           `json:"kinds"`
	ProtectedNamespaces []string        `json:"protectedNamespaces"`
	AdmissionPolicy     AdmissionPolicy `json:"admissionPolicy"`
	Cilium              Cilium          `json:"cilium"`
	Reconcile           Reconcile       `json:"reconcile"`
}

// Default returns the configuration the chart's default values produce.
func Default() *Config {
	return &Config{
		Namespace:           v1alpha1.DefaultNamespace,
		Kinds:               Kinds{CiliumNamespaced: true},
		ProtectedNamespaces: []string{"kube-system", v1alpha1.DefaultNamespace},
		AdmissionPolicy: AdmissionPolicy{
			Enabled:          true,
			Required:         true,
			GitOpsAppliers:   []string{},
			SystemDeleters:   []string{"system:serviceaccount:kube-system:generic-garbage-collector", "system:serviceaccount:kube-system:namespace-controller"},
			BreakGlassGroups: []string{},
		},
		Cilium: Cilium{Namespace: "kube-system"},
		Reconcile: Reconcile{
			Resync:                metav1.Duration{Duration: 10 * time.Minute},
			ProbeTimeout:          metav1.Duration{Duration: 2 * time.Minute},
			ProbeMaxAge:           metav1.Duration{Duration: 5 * time.Minute},
			DriftFightCorrections: 5,
		},
	}
}

// Load reads a configuration file and overlays it on Default.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse overlays data on Default (fields absent from data keep their default),
// rejects unknown fields and validates the result.
func Parse(data []byte) (*Config, error) {
	c := Default()
	if err := yaml.UnmarshalStrict(data, c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

var labelRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// Validate checks the configuration. Families not served in this release are errors.
func (c *Config) Validate() error {
	switch {
	case !labelRE.MatchString(c.Namespace):
		return fmt.Errorf("namespace %q must be a DNS-1123 label", c.Namespace)
	case !labelRE.MatchString(c.Cilium.Namespace):
		return fmt.Errorf("cilium.namespace %q must be a DNS-1123 label", c.Cilium.Namespace)
	case c.AdmissionPolicy.Required && !c.AdmissionPolicy.Enabled:
		return fmt.Errorf("admissionPolicy.required needs admissionPolicy.enabled")
	case c.Reconcile.Resync.Duration <= 0 || c.Reconcile.ProbeTimeout.Duration <= 0 || c.Reconcile.ProbeMaxAge.Duration <= 0:
		return fmt.Errorf("reconcile durations must be positive")
	case c.Reconcile.DriftFightCorrections < 1:
		return fmt.Errorf("reconcile.driftFightCorrections must be at least 1")
	}
	for _, ns := range c.ProtectedNamespaces {
		if !labelRE.MatchString(ns) {
			return fmt.Errorf("protectedNamespaces: %q must be a DNS-1123 label", ns)
		}
	}
	families := c.Kinds.EnabledFamilies()
	if len(families) == 0 {
		return fmt.Errorf("kinds: enable at least one family")
	}
	for _, f := range families {
		served := false
		milestone := ""
		for _, k := range kinds.All {
			if k.Family == f {
				served = served || k.Served
				milestone = k.Milestone
			}
		}
		if !served {
			return fmt.Errorf("kinds.%s: not served until milestone %s", f, milestone)
		}
	}
	return nil
}

// ProtectedSet returns ProtectedNamespaces plus the operator namespace and
// the Cilium namespace, which are always protected, sorted and unique.
func (c *Config) ProtectedSet() []string {
	out := append(slices.Clone(c.ProtectedNamespaces), c.Namespace, c.Cilium.Namespace)
	slices.Sort(out)
	return slices.Compact(out)
}

// IsProtected reports whether namespace is in ProtectedSet.
func (c *Config) IsProtected(namespace string) bool {
	return slices.Contains(c.ProtectedSet(), namespace)
}
