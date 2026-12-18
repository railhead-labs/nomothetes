package opconfig

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nomothetes/nomothetes/internal/kinds"
)

func TestDefault(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("Default must be valid: %v", err)
	}
	if c.Namespace != "nomothetes-system" || !c.Kinds.CiliumNamespaced || c.Kinds.CiliumClusterwide {
		t.Fatalf("Default = %+v", c)
	}
	if !c.AdmissionPolicy.Enabled || !c.AdmissionPolicy.Required {
		t.Fatal("admission policy must be enabled and required by default")
	}
	wantDeleters := []string{
		"system:serviceaccount:kube-system:generic-garbage-collector",
		"system:serviceaccount:kube-system:namespace-controller",
	}
	if !slices.Equal(c.AdmissionPolicy.SystemDeleters, wantDeleters) {
		t.Fatalf("SystemDeleters = %v", c.AdmissionPolicy.SystemDeleters)
	}
	if !slices.Equal(c.ProtectedNamespaces, []string{"kube-system", "nomothetes-system"}) {
		t.Fatalf("ProtectedNamespaces = %v", c.ProtectedNamespaces)
	}
	if c.Reconcile.Resync.Duration != 10*time.Minute || c.Reconcile.ProbeTimeout.Duration != 2*time.Minute ||
		c.Reconcile.ProbeMaxAge.Duration != 5*time.Minute || c.Reconcile.DriftFightCorrections != 5 {
		t.Fatalf("Reconcile = %+v", c.Reconcile)
	}
}

func TestParseOverlaysDefaults(t *testing.T) {
	c, err := Parse([]byte(`
kinds: {ciliumClusterwide: true}
protectedNamespaces: [kube-system, nomothetes-system, cilium]
admissionPolicy: {breakGlassGroups: [platform-breakglass]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Kinds.CiliumNamespaced || !c.Kinds.CiliumClusterwide {
		t.Fatalf("kinds = %+v (ciliumNamespaced must keep its default)", c.Kinds)
	}
	if len(c.ProtectedNamespaces) != 3 || c.AdmissionPolicy.BreakGlassGroups[0] != "platform-breakglass" {
		t.Fatalf("config = %+v", c)
	}
	if !c.AdmissionPolicy.Required || len(c.AdmissionPolicy.SystemDeleters) != 2 {
		t.Fatal("unset admission fields must keep their defaults")
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":     "extra: 1\n",
		"tetragon in M0":    "kinds: {tetragonNamespaced: true}\n",
		"routes in M0":      "kinds: {gatewayRoutes: true}\n",
		"required needs on": "admissionPolicy: {enabled: false, required: true}\n",
		"bad namespace":     "protectedNamespaces: [Kube_System]\n",
		"empty namespace":   "namespace: \"\"\n",
		"zero resync":       "reconcile: {resync: 0s}\n",
		"zero driftfight":   "reconcile: {driftFightCorrections: 0}\n",
		"no family enabled": "kinds: {ciliumNamespaced: false}\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse should fail", name)
		}
	}
}

func TestEnabledFamilies(t *testing.T) {
	c := Default()
	c.Kinds.CiliumClusterwide = true
	got := c.Kinds.EnabledFamilies()
	want := []kinds.Family{kinds.FamilyCiliumNamespaced, kinds.FamilyCiliumClusterwide}
	if !slices.Equal(got, want) {
		t.Fatalf("EnabledFamilies = %v, want %v", got, want)
	}
	if !c.Kinds.Enabled(kinds.FamilyCiliumClusterwide) || c.Kinds.Enabled(kinds.FamilyGatewayRoutes) {
		t.Fatal("Enabled is wrong")
	}
}

func TestIsProtected(t *testing.T) {
	c := Default()
	if !c.IsProtected("kube-system") || c.IsProtected("shop") {
		t.Fatal("IsProtected is wrong")
	}
	c.ProtectedNamespaces = []string{"payments"}
	c.Cilium.Namespace = "cilium"
	if !c.IsProtected("nomothetes-system") || !c.IsProtected("cilium") || !c.IsProtected("payments") {
		t.Fatal("the operator and Cilium namespaces must always be protected")
	}
	if !slices.Equal(c.ProtectedSet(), []string{"cilium", "nomothetes-system", "payments"}) {
		t.Fatalf("ProtectedSet = %v", c.ProtectedSet())
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("kinds: {ciliumClusterwide: true}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || !c.Kinds.CiliumClusterwide {
		t.Fatalf("Load = %+v, %v", c, err)
	}
}

// encoding/json matches keys without regard to case, and the sorted key
// order lets a lower-case copy override the camelCase key a reviewer reads.
// Parse matches keys exactly, so a case variant is an unknown field.
func TestParseRejectsCaseFoldedKeys(t *testing.T) {
	cases := map[string]string{
		"lone case variant":     "Namespace: other\n",
		"hidden lowercase copy": "kinds: {ciliumClusterwide: true, ciliumclusterwide: false}\n",
		"case-variant section":  "AdmissionPolicy: {gitopsAppliers: [flux]}\n",
		"hidden required":       "admissionPolicy: {required: true, Required: false}\n",
		"hidden nested timing":  "reconcile: {driftFightCorrections: 5, driftfightcorrections: 1}\n",
		"json case variant":     "{\"cilium\": {\"Namespace\": \"cilium\"}}\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse should fail", name)
		}
	}
}

// sigs.k8s.io/yaml converts only the first document, so a "---" line would
// hide every later document from the operator while a reviewer still reads it.
func TestParseRejectsMoreThanOneDocument(t *testing.T) {
	for name, doc := range map[string]string{
		"second document":    "kinds: {ciliumNamespaced: true}\n---\nadmissionPolicy: {enabled: false, required: false}\n",
		"empty first":        "---\n# note\n---\nkinds: {ciliumClusterwide: true}\n",
		"trailing separator": "kinds: {ciliumClusterwide: true}\n---\n",
		"document after end": "namespace: nomothetes-system\n...\nkinds: {ciliumClusterwide: true}\n",
		"two JSON objects":   "{\"namespace\": \"a\"}\n{\"namespace\": \"b\"}\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "exactly one YAML document") {
			t.Errorf("%s: Parse must reject more than one document, got %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"leading separator": "---\nkinds: {ciliumClusterwide: true}\n",
		"end marker":        "kinds: {ciliumClusterwide: true}\n...\n",
	} {
		c, err := Parse([]byte(doc))
		if err != nil || !c.Kinds.CiliumClusterwide || !c.Kinds.CiliumNamespaced {
			t.Errorf("%s: Parse must accept a single document: %+v, %v", name, c, err)
		}
	}
	for name, doc := range map[string]string{"comment only": "# defaults\n", "empty": ""} {
		c, err := Parse([]byte(doc))
		if err != nil || c.Namespace != "nomothetes-system" || !c.AdmissionPolicy.Required {
			t.Errorf("%s: Parse must return the defaults: %+v, %v", name, c, err)
		}
	}
}

// A DNS-1123 label is at most 63 characters.
func TestParseLabelLength(t *testing.T) {
	long, fits := strings.Repeat("a", 64), strings.Repeat("a", 63)
	docs := map[string]func(string) string{
		"namespace":           func(v string) string { return "namespace: " + v + "\n" },
		"cilium.namespace":    func(v string) string { return "cilium: {namespace: " + v + "}\n" },
		"protectedNamespaces": func(v string) string { return "protectedNamespaces: [" + v + "]\n" },
	}
	for name, doc := range docs {
		_, err := Parse([]byte(doc(long)))
		if err == nil || !strings.Contains(err.Error(), "must be a DNS-1123 label") {
			t.Errorf("%s: a 64-character value must be rejected, got %v", name, err)
		}
		if _, err := Parse([]byte(doc(fits))); err != nil {
			t.Errorf("%s: a 63-character value must be accepted: %v", name, err)
		}
	}
}
