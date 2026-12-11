// Package bundles embeds the CRD schemas that `nomo lint` validates against
// offline: the Cilium CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy
// CRDs of every maintained Cilium minor, and Nomothetes' own ManagedPolicy and
// ClusterManagedPolicy CRDs. Validation uses the API server's own code
// (k8s.io/apiextensions-apiserver), so lint reports what a Strict create would.
//
// Ownership: M0.05. Refreshing a Cilium bundle is a maintenance task (design
// §12): download the files, update ciliumFiles, run the tests.
package bundles

import (
	"embed"
	"errors"
	"fmt"
	"sync"
)

//go:embed crds
var crdFS embed.FS

// NewestCiliumMinor is the Cilium minor lint uses when none is given.
const NewestCiliumMinor = 20

// CiliumMinors lists the Cilium minors with an embedded schema, oldest first.
var CiliumMinors = []int{18, 19, 20}

// ciliumVersions maps a minor to the exact Cilium release its CRDs come from.
var ciliumVersions = map[int]string{18: "1.18.17", 19: "1.19.11", 20: "1.20.5"}

// file is one embedded CRD file with the sha256 it must have.
type file struct {
	Path   string // path inside crdFS
	SHA256 string // lowercase hex sha256 of the file bytes
}

// ciliumFiles are the upstream files, byte for byte, from
// https://raw.githubusercontent.com/cilium/cilium/v<version>/pkg/k8s/apis/cilium.io/client/crds/v2/<name>.yaml
var ciliumFiles = []file{
	{"crds/cilium/v1.18.17/ciliumnetworkpolicies.yaml", "6be92d49dbdbdb23e41b07dd6e88649162e40b06f4dc2e68b06c75b0e92346e3"},
	{"crds/cilium/v1.18.17/ciliumclusterwidenetworkpolicies.yaml", "c54b5358d006638a29257e97c1f1d417005ce999fce32c0270960fc4f75c246b"},
	{"crds/cilium/v1.19.11/ciliumnetworkpolicies.yaml", "1b1738a904de1152c43078e6a873440aea100f30f10ce5ed4e8622524c13fa43"},
	{"crds/cilium/v1.19.11/ciliumclusterwidenetworkpolicies.yaml", "ae742b7ad66ddb4af752b6ae9787f2d3bc4597e3f29df80417967767f9bf2a79"},
	{"crds/cilium/v1.20.5/ciliumnetworkpolicies.yaml", "5d9d055b16209e8b20eb7ec4a2fda24697ee333d45ac165ed5eadc111ae7371c"},
	{"crds/cilium/v1.20.5/ciliumclusterwidenetworkpolicies.yaml", "2f151c82ad39a21a707e9974fbce6a0e5fe42d04e499503c23dc73854d8c766a"},
}

// nomothetesFiles are copies of config/crd/bases, kept equal by `make bundles`
// and checked by TestNomothetesCRDsMatchConfig.
var nomothetesFiles = []string{
	"crds/nomothetes/policy.nomothetes.io_managedpolicies.yaml",
	"crds/nomothetes/policy.nomothetes.io_clustermanagedpolicies.yaml",
}

// ErrNoBundle is returned for a kind that has no embedded schema.
var ErrNoBundle = errors.New("no embedded schema for this kind")

// CiliumVersion returns the Cilium release whose CRDs back minor.
func CiliumVersion(minor int) (string, bool) {
	v, ok := ciliumVersions[minor]
	return v, ok
}

var (
	cacheMu sync.Mutex
	cache   = map[string]*Schema{}
)

// For returns the schema for apiVersion and kind. ciliumMinor picks the Cilium
// bundle; 0 means NewestCiliumMinor. It returns ErrNoBundle for any other
// kind, and an error for an unknown Cilium minor.
func For(apiVersion, kind string, ciliumMinor int) (*Schema, error) {
	if ciliumMinor == 0 {
		ciliumMinor = NewestCiliumMinor
	}
	var path string
	switch {
	case apiVersion == "policy.nomothetes.io/v1alpha1" && kind == "ManagedPolicy":
		path = nomothetesFiles[0]
	case apiVersion == "policy.nomothetes.io/v1alpha1" && kind == "ClusterManagedPolicy":
		path = nomothetesFiles[1]
	case apiVersion == "cilium.io/v2" && (kind == "CiliumNetworkPolicy" || kind == "CiliumClusterwideNetworkPolicy"):
		v, ok := ciliumVersions[ciliumMinor]
		if !ok {
			return nil, fmt.Errorf("no Cilium schema for minor %d (have %v)", ciliumMinor, CiliumMinors)
		}
		name := "ciliumnetworkpolicies.yaml"
		if kind == "CiliumClusterwideNetworkPolicy" {
			name = "ciliumclusterwidenetworkpolicies.yaml"
		}
		path = "crds/cilium/v" + v + "/" + name
	default:
		return nil, fmt.Errorf("%s %s: %w", apiVersion, kind, ErrNoBundle)
	}
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if s, ok := cache[path]; ok {
		return s, nil
	}
	data, err := crdFS.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := compile(data, apiVersion)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cache[path] = s
	return s, nil
}
