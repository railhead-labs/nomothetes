package version

import (
	"fmt"
	"regexp"
	"strconv"
)

// The Kubernetes floor (design §12 and §16.3 item 1): the oldest Kubernetes
// minor Nomothetes supports. envtest runs it as EnvtestFloorVersion, the kind
// floor profile (M0.09) on a kindest/node v1.33 image with Cilium 1.18, and
// the k3s floor host (M0.09) as single-node k3s v1.33.13+k3s2 on arm64; the
// floor host never gates CI.
const (
	KubernetesFloorMajor = 1
	KubernetesFloorMinor = 33
	// KubernetesFloor is the floor as people write it; doctor and the docs print it.
	KubernetesFloor = "1.33"
	// ChartKubeVersion is the Helm chart's kubeVersion constraint (M0.04). The
	// "-0" admits provider builds such as v1.33.5-eks-3025e55, which semver
	// reads as pre-releases; build metadata such as +k3s2 never matters.
	ChartKubeVersion = ">=1.33.0-0"
	// EnvtestFloorVersion is the envtest build of the floor: the newest 1.33
	// build in the pinned envtest index, and the first entry of the Makefile's
	// ENVTEST_K8S_VERSIONS.
	EnvtestFloorVersion = "1.33.0"
)

var kubeVersionRE = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)(\.[0-9]+)?([-+][0-9A-Za-z.+-]*)?$`)

// ParseKubernetesVersion returns the major and minor numbers of a Kubernetes
// version as the API server reports it in GitVersion, for example
// "v1.33.13+k3s2", "v1.33.5-eks-3025e55" or "v1.36.4".
func ParseKubernetesVersion(gitVersion string) (major, minor int, err error) {
	m := kubeVersionRE.FindStringSubmatch(gitVersion)
	if m == nil {
		return 0, 0, fmt.Errorf("%q is not a Kubernetes version", gitVersion)
	}
	if major, err = strconv.Atoi(m[1]); err != nil {
		return 0, 0, fmt.Errorf("%q: major: %w", gitVersion, err)
	}
	if minor, err = strconv.Atoi(m[2]); err != nil {
		return 0, 0, fmt.Errorf("%q: minor: %w", gitVersion, err)
	}
	return major, minor, nil
}

// KubernetesSupported reports whether a server GitVersion is at or above the
// floor. doctor fails its API check when it is not.
func KubernetesSupported(gitVersion string) (bool, error) {
	major, minor, err := ParseKubernetesVersion(gitVersion)
	if err != nil {
		return false, err
	}
	return major > KubernetesFloorMajor || (major == KubernetesFloorMajor && minor >= KubernetesFloorMinor), nil
}
