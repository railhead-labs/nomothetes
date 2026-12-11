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
