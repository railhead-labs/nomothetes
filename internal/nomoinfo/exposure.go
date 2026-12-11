package nomoinfo

// Exposure is the query API's network exposure (design §5). The query API
// (M1) serves data only while it is ExposureRestricted.
type Exposure string

const (
	// ExposureRestricted: CNP nomothetes-operator exists in the operator
	// namespace, its spec equals the chart's copy, Cilium reports Valid=True,
	// and cilium-config enable-policy is default, always or absent.
	ExposureRestricted Exposure = "Restricted"
	// ExposureUnrestricted: networkPolicy.enabled is false, enable-policy is
	// never, or the CNP is missing, invalid or differs from the chart's copy.
	ExposureUnrestricted Exposure = "Unrestricted"
	// ExposureUnknown: the operator could not read what it needs, or
	// enable-policy holds a value Cilium does not know.
	ExposureUnknown Exposure = "Unknown"
)

const (
	// OperatorNetworkPolicyName is the operator's own CiliumNetworkPolicy.
	OperatorNetworkPolicyName = "nomothetes-operator"
	// OperatorNetworkPolicyKey is the nomothetes-config key that holds the
	// chart-rendered spec of that CNP. The key is absent when
	// networkPolicy.enabled is false.
	OperatorNetworkPolicyKey = "operator-networkpolicy.yaml"
)
