package bundles

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCiliumFilesMatchTheirChecksums(t *testing.T) {
	if len(ciliumFiles) != 2*len(CiliumMinors) {
		t.Fatalf("want two files per minor, got %d", len(ciliumFiles))
	}
	for _, f := range ciliumFiles {
		data, err := crdFS.ReadFile(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != f.SHA256 {
			t.Errorf("%s: sha256 %s, want %s", f.Path, got, f.SHA256)
		}
	}
}

func TestNomothetesCRDsMatchConfig(t *testing.T) {
	for _, p := range nomothetesFiles {
		embedded, err := crdFS.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		onDisk, err := os.ReadFile(filepath.Join("..", "..", "config", "crd", "bases", filepath.Base(p)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(embedded, onDisk) {
			t.Errorf("%s differs from config/crd/bases; run `make bundles`", p)
		}
	}
}

func TestForEveryKindAndMinor(t *testing.T) {
	for _, m := range append([]int{0}, CiliumMinors...) {
		for _, k := range []string{"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"} {
			s, err := For("cilium.io/v2", k, m)
			if err != nil || s.Kind != k {
				t.Fatalf("For(%s, %d) = %v, %v", k, m, s, err)
			}
		}
	}
	for _, k := range []string{"ManagedPolicy", "ClusterManagedPolicy"} {
		if _, err := For("policy.nomothetes.io/v1alpha1", k, 0); err != nil {
			t.Fatalf("For(%s) = %v", k, err)
		}
	}
	if _, err := For("gateway.networking.k8s.io/v1", "HTTPRoute", 0); !errors.Is(err, ErrNoBundle) {
		t.Fatalf("HTTPRoute error = %v, want ErrNoBundle", err)
	}
	if _, err := For("cilium.io/v2", "CiliumNetworkPolicy", 17); err == nil {
		t.Fatal("minor 17 must fail")
	}
}

// TestEveryCiliumReleaseHasItsFiles checks that each release in
// ciliumVersions, and each minor in CiliumMinors, has both CRD files listed
// in ciliumFiles, so For never reaches a file the checksum test skipped.
func TestEveryCiliumReleaseHasItsFiles(t *testing.T) {
	listed := map[string]bool{}
	for _, f := range ciliumFiles {
		listed[f.Path] = true
	}
	for minor, v := range ciliumVersions {
		for _, name := range []string{"ciliumnetworkpolicies.yaml", "ciliumclusterwidenetworkpolicies.yaml"} {
			if p := "crds/cilium/v" + v + "/" + name; !listed[p] {
				t.Errorf("minor %d (Cilium %s): %s is not in ciliumFiles", minor, v, p)
			}
		}
	}
	if len(ciliumVersions) != len(CiliumMinors) {
		t.Errorf("ciliumVersions has %d releases, CiliumMinors %d minors", len(ciliumVersions), len(CiliumMinors))
	}
	for _, m := range CiliumMinors {
		if _, ok := CiliumVersion(m); !ok {
			t.Errorf("minor %d is in CiliumMinors but has no release in ciliumVersions", m)
		}
	}
}

func TestNewestCiliumMinorIsTheLastMinor(t *testing.T) {
	if len(CiliumMinors) == 0 || NewestCiliumMinor != CiliumMinors[len(CiliumMinors)-1] {
		t.Fatalf("NewestCiliumMinor = %d, want the last of CiliumMinors %v", NewestCiliumMinor, CiliumMinors)
	}
}

func TestSchemaScope(t *testing.T) {
	for _, c := range []struct {
		apiVersion, kind string
		namespaced       bool
	}{
		{"cilium.io/v2", "CiliumNetworkPolicy", true},
		{"cilium.io/v2", "CiliumClusterwideNetworkPolicy", false},
		{"policy.nomothetes.io/v1alpha1", "ManagedPolicy", true},
		{"policy.nomothetes.io/v1alpha1", "ClusterManagedPolicy", false},
	} {
		for _, m := range CiliumMinors {
			s, err := For(c.apiVersion, c.kind, m)
			if err != nil {
				t.Fatalf("For(%s, %d): %v", c.kind, m, err)
			}
			if s.Namespaced != c.namespaced {
				t.Errorf("%s (minor %d): Namespaced = %v, want %v", c.kind, m, s.Namespaced, c.namespaced)
			}
		}
	}
}
