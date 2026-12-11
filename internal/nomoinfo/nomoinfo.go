// Package nomoinfo defines the nomothetes-info ConfigMap. The operator leader
// writes it at most once a minute; `check`, `plan` and `doctor` read it with
// the nomothetes-view-info Role. It holds no secrets.
package nomoinfo

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	sigsjson "sigs.k8s.io/json"
)

const (
	// Name is the ConfigMap name. The chart creates it in the operator namespace.
	Name = "nomothetes-info"
	// DataKey holds the JSON form of Info.
	DataKey = "info.json"
	// Schema identifies the Info format.
	Schema = "nomothetes.io/info/v1"
	// MaxAge: readers treat an older UpdatedAt as stale (EVAL-004 in check).
	MaxAge = 5 * time.Minute
)

// GuardState mirrors the operator's admission guard (design §3 step 1).
type GuardState string

const (
	GuardGuarded   GuardState = "Guarded"
	GuardMissing   GuardState = "GuardMissing"
	GuardUnguarded GuardState = "Unguarded"
)

// Guard reports the VAP guard.
type Guard struct {
	State GuardState `json:"state"`
	// Mismatches name what differs, for example "nomothetes-authorizer: failurePolicy".
	Mismatches []string `json:"mismatches,omitempty"`
}

// CiliumConfig holds raw cilium-config values. "" means the key is absent.
type CiliumConfig struct {
	EnableNonDefaultDenyPolicies  string `json:"enableNonDefaultDenyPolicies"`  // enable-non-default-deny-policies
	EnablePolicy                  string `json:"enablePolicy"`                  // enable-policy: default|always|never
	EnableK8sNetworkPolicy        string `json:"enableK8sNetworkPolicy"`        // enable-k8s-networkpolicy
	EnableK8sClusterNetworkPolicy string `json:"enableK8sClusterNetworkPolicy"` // enable-k8s-cluster-network-policy (1.20+)
	PolicyDefaultLocalCluster     string `json:"policyDefaultLocalCluster"`     // policy-default-local-cluster
	DisableEndpointCRD            string `json:"disableEndpointCRD"`            // disable-endpoint-crd
	ClusterName                   string `json:"clusterName"`                   // cluster-name
	Labels                        string `json:"labels"`                        // labels (identity label filter)
	ValidateNetworkPolicy         string `json:"validateNetworkPolicy"`         // validate-network-policy
}

// ShadowSafe reports whether candidates stay non-enforcing: Cilium honours
// enableDefaultDeny: false only when enable-non-default-deny-policies is true.
// A false, missing or unreadable value is not safe (design §16.3 item 8).
func (c CiliumConfig) ShadowSafe() bool {
	v, known := ParseBool(c.EnableNonDefaultDenyPolicies)
	return known && v
}

// Cilium describes the cluster's Cilium.
type Cilium struct {
	// Version is the semver from the cilium-agent image tag, or "unknown".
	Version   string       `json:"version"`
	Namespace string       `json:"namespace"`
	Config    CiliumConfig `json:"config"`
	// OperatorLeaseHeld is true when the cilium-operator leader Lease is held,
	// so its Valid condition writer is running.
	OperatorLeaseHeld bool `json:"operatorLeaseHeld"`
}

// Capabilities are feature flags readers branch on. M1+ adds more fields.
type Capabilities struct {
	// NetworkPolicyAPIPresent is true when ClusterNetworkPolicy or
	// AdminNetworkPolicy is served.
	NetworkPolicyAPIPresent bool `json:"networkPolicyApiPresent"`
	// VisibilityTested is true when this Cilium minor passed the visibility spike (M0.10).
	VisibilityTested bool `json:"visibilityTested"`
}

// Info is the content of nomothetes-info.
type Info struct {
	Schema          string    `json:"schema"`
	UpdatedAt       time.Time `json:"updatedAt"`
	OperatorVersion string    `json:"operatorVersion"`
	// ClusterUID is the kube-system namespace uid.
	ClusterUID          string       `json:"clusterUID"`
	Guard               Guard        `json:"guard"`
	ProtectedNamespaces []string     `json:"protectedNamespaces"` // opconfig.Config.ProtectedSet()
	Families            []string     `json:"families"`            // enabled kinds.Family values
	Cilium              Cilium       `json:"cilium"`
	Capabilities        Capabilities `json:"capabilities"`
	// QueryAPIExposure says whether the operator's own CNP restricts the
	// query API port (design §5). Added by M0.04.
	QueryAPIExposure Exposure `json:"queryApiExposure"`
}

// ToConfigMap returns the ConfigMap holding i.
func (i *Info) ToConfigMap(namespace string) (*corev1.ConfigMap, error) {
	b, err := json.Marshal(i)
	if err != nil {
		return nil, err
	}
	return &corev1.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: Name, Namespace: namespace},
		Data:       map[string]string{DataKey: string(b)},
	}, nil
}

// FromConfigMap decodes Info and checks the schema. Unknown fields are
// ignored: design §10 supports nomo N-1 against operator N, and a newer
// operator may add fields. Schema must still equal Schema exactly. A change
// that older readers would misread gets a new Schema value, not a new field.
// Callers report another schema as CLI/operator skew outside N and N-1: an
// environment error (exit 4, design §10) that no consent clears, not EVAL-004.
//
// Keys match case-sensitively and a duplicate key is an error, so a hidden
// copy such as "EnableNonDefaultDenyPolicies" next to the real key cannot
// change what a reader sees (encoding/json would fold case and let the last
// duplicate win). A case variant is just an unknown field and is ignored.
func FromConfigMap(cm *corev1.ConfigMap) (*Info, error) {
	raw, ok := cm.Data[DataKey]
	if !ok {
		return nil, fmt.Errorf("%s: key %s missing", Name, DataKey)
	}
	var i Info
	strict, err := sigsjson.UnmarshalStrict([]byte(raw), &i, sigsjson.DisallowDuplicateFields)
	if err == nil && len(strict) > 0 {
		// One line, not errors.Join: findings sanitize newlines away, which
		// would run the messages together.
		msgs := make([]string, len(strict))
		for n, e := range strict {
			msgs[n] = e.Error()
		}
		err = errors.New(strings.Join(msgs, "; "))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Name, err)
	}
	if i.Schema != Schema {
		return nil, fmt.Errorf("%s: schema is %q, want %q", Name, i.Schema, Schema)
	}
	return &i, nil
}

// Stale reports whether i cannot be trusted as current at now: UpdatedAt is
// more than MaxAge before now, or more than MaxAge after it. A reader cannot
// trust a timestamp from the future; accepting one would stretch the
// freshness window by the operator's clock lead (design §16.3 item 8).
func (i *Info) Stale(now time.Time) bool {
	age := now.Sub(i.UpdatedAt)
	return age > MaxAge || age < -MaxAge
}

// ParseBool parses a cilium-config boolean. known is false for "" and
// anything strconv.ParseBool rejects.
func ParseBool(raw string) (val, known bool) {
	v, err := strconv.ParseBool(strings.TrimSpace(raw))
	if err != nil {
		return false, false
	}
	return v, true
}

var ciliumVersionRE = regexp.MustCompile(`^v?1\.(\d+)\.\d+`)

// CiliumMinor returns the minor of a Cilium 1.x version (20 for "1.20.5"), or
// 0 when the version is not a 1.x semver.
func CiliumMinor(version string) int {
	m := ciliumVersionRE.FindStringSubmatch(version)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}
