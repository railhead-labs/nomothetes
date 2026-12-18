package version

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFloorConstantsAgree(t *testing.T) {
	if want := fmt.Sprintf("%d.%d", KubernetesFloorMajor, KubernetesFloorMinor); KubernetesFloor != want {
		t.Fatalf("KubernetesFloor = %q, want %q", KubernetesFloor, want)
	}
	if want := ">=" + KubernetesFloor + ".0-0"; ChartKubeVersion != want {
		t.Fatalf("ChartKubeVersion = %q, want %q", ChartKubeVersion, want)
	}
	major, minor, err := ParseKubernetesVersion(EnvtestFloorVersion)
	if err != nil || major != KubernetesFloorMajor || minor != KubernetesFloorMinor {
		t.Fatalf("EnvtestFloorVersion %q is not the floor: %d.%d, %v", EnvtestFloorVersion, major, minor, err)
	}
}

func TestParseKubernetesVersion(t *testing.T) {
	cases := map[string][2]int{
		"v1.33.13+k3s2":       {1, 33}, // a k3s build: the k3s floor host's
		"v1.33.5-eks-3025e55": {1, 33},
		"v1.33.5-gke.1080000": {1, 33},
		"v1.36.4":             {1, 36},
		"1.37.0":              {1, 37},
		"v1.38":               {1, 38},
	}
	for in, want := range cases {
		major, minor, err := ParseKubernetesVersion(in)
		if err != nil || major != want[0] || minor != want[1] {
			t.Errorf("ParseKubernetesVersion(%q) = %d.%d, %v; want %d.%d", in, major, minor, err, want[0], want[1])
		}
	}
	for _, bad := range []string{"", "v1", "v1.x.0", "1.33 ", "kubernetes v1.33.0", "v1.33.0\n", "v99999999999999999999.1.0"} {
		if _, _, err := ParseKubernetesVersion(bad); err == nil {
			t.Errorf("ParseKubernetesVersion(%q) should fail", bad)
		}
	}
}

func TestKubernetesSupported(t *testing.T) {
	for in, want := range map[string]bool{
		"v1.33.13+k3s2": true, // a k3s build: the k3s floor host's
		"v1.33.0":       true,
		"v1.37.0":       true,
		"v2.0.0":        true,
		"v1.32.11":      false,
		"v1.29.15":      false,
		"v0.99.0":       false,
	} {
		got, err := KubernetesSupported(in)
		if err != nil || got != want {
			t.Errorf("KubernetesSupported(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := KubernetesSupported("not-a-version"); err == nil {
		t.Error("KubernetesSupported must fail on an unparseable version")
	}
}

// The Makefile's envtest matrix is the floor plus the newest two minors
// (design §11). This catches a floor change that misses the Makefile.
func TestMakefileEnvtestMatrixStartsAtTheFloor(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var versions []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), "ENVTEST_K8S_VERSIONS ?="); ok {
			versions = strings.Fields(rest)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(versions) != 3 || versions[0] != EnvtestFloorVersion {
		t.Fatalf("ENVTEST_K8S_VERSIONS = %v, want %s and the newest two minors", versions, EnvtestFloorVersion)
	}
	last := 0
	for _, v := range versions {
		major, minor, err := ParseKubernetesVersion(v)
		if err != nil || major != KubernetesFloorMajor || minor <= last {
			t.Fatalf("ENVTEST_K8S_VERSIONS = %v: %q must be a newer 1.x minor than the one before (%v)", versions, v, err)
		}
		last = minor
	}
}
