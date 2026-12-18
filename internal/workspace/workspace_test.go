package workspace

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const sample = `
clusters:
- {name: dev-us,  context: kind-nomo, class: dev,  delivery: direct, clusterUID: 6f1c-uid, server: https://127.0.0.1:6443}
- {name: stage-eu, context: stage-eu, class: stage, delivery: gitops, clusterUID: 7b2d-uid}
- {name: prod-eu, context: prod-eu,   class: prod, delivery: gitops, clusterUID: 9a02-uid, server: https://prod-eu.example:6443}
layout: nomothetes/{cluster}/{namespace}/{kind}-{name}.yaml
waves: [[dev-us], [stage-eu], [prod-eu]]
gates:
  default: {minObserve: 24h, maxWouldDrop: 0, maxIncompleteHours: 2, maxTransitionShare: 0.1, requireTraffic: true}
  prod:    {minObserve: 72h}
  bypassApprovers: ["@org/platform"]
`

func mustParse(t *testing.T, s string) *Workspace {
	t.Helper()
	w, err := Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestParseSample(t *testing.T) {
	w := mustParse(t, sample)
	if len(w.Clusters) != 3 || w.Clusters[0].Class != ClassDev || w.Clusters[2].Delivery != DeliveryGitOps {
		t.Fatalf("clusters = %+v", w.Clusters)
	}
	if w.Gates.Default.MinObserve.Duration != 24*time.Hour || *w.Gates.Default.MaxTransitionShare != 0.1 {
		t.Fatalf("default gates = %+v", w.Gates.Default)
	}
}

func TestParseDefaultsLayout(t *testing.T) {
	w := mustParse(t, "clusters: []\n")
	if w.Layout != DefaultLayout {
		t.Fatalf("Layout = %q", w.Layout)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":      "clusters: []\nextra: 1\n",
		"bad class":          "clusters:\n- {name: a, context: a, class: qa, delivery: direct, clusterUID: u}\n",
		"bad delivery":       "clusters:\n- {name: a, context: a, class: dev, delivery: ftp, clusterUID: u}\n",
		"missing uid":        "clusters:\n- {name: a, context: a, class: dev, delivery: direct}\n",
		"duplicate name":     "clusters:\n- {name: a, context: a, class: dev, delivery: direct, clusterUID: u}\n- {name: a, context: b, class: dev, delivery: direct, clusterUID: v}\n",
		"duplicate uid":      "clusters:\n- {name: a, context: a, class: dev, delivery: direct, clusterUID: u}\n- {name: b, context: b, class: dev, delivery: direct, clusterUID: u}\n",
		"wave unknown":       "clusters:\n- {name: a, context: a, class: dev, delivery: direct, clusterUID: u}\nwaves: [[b]]\n",
		"wave twice":         "clusters:\n- {name: a, context: a, class: dev, delivery: direct, clusterUID: u}\nwaves: [[a], [a]]\n",
		"layout no name":     "clusters: []\nlayout: x/{cluster}/{namespace}/{kind}.yaml\n",
		"layout bad token":   "clusters: []\nlayout: x/{cluster}/{namespace}/{kind}-{name}-{env}.yaml\n",
		"bad cluster name":   "clusters:\n- {name: Dev_US, context: a, class: dev, delivery: direct, clusterUID: u}\n",
		"share above one":    "clusters: []\ngates: {default: {maxTransitionShare: 1.5}}\n",
		"negative wouldDrop": "clusters: []\ngates: {default: {maxWouldDrop: -1}}\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse should fail", name)
		}
	}
}

func TestResolve(t *testing.T) {
	w := mustParse(t, sample)
	c, class, ok := w.Resolve("6f1c-uid", "https://127.0.0.1:6443")
	if !ok || class != ClassDev || c.Name != "dev-us" {
		t.Fatalf("Resolve(dev) = %+v %s %v", c, class, ok)
	}
	if _, class, ok := w.Resolve("7b2d-uid", "https://any.example"); !ok || class != ClassStage {
		t.Fatalf("an entry without server matches any server: %s %v", class, ok)
	}
	if _, class, ok := w.Resolve("6f1c-uid", "https://10.0.0.1:6443"); ok || class != ClassProd {
		t.Fatalf("a server mismatch must count as unknown and prod: %s %v", class, ok)
	}
	if _, class, ok := w.Resolve("unknown-uid", ""); ok || class != ClassProd {
		t.Fatalf("an unknown uid must be prod: %s %v", class, ok)
	}
	var nilWS *Workspace
	if _, class, ok := nilWS.Resolve("6f1c-uid", ""); ok || class != ClassProd {
		t.Fatal("a missing workspace must resolve to prod")
	}
}

func TestWaveOf(t *testing.T) {
	w := mustParse(t, sample)
	if i, ok := w.WaveOf("stage-eu"); !ok || i != 1 {
		t.Fatalf("WaveOf(stage-eu) = %d %v", i, ok)
	}
	if _, ok := w.WaveOf("nowhere"); ok {
		t.Fatal("WaveOf(nowhere) must fail")
	}
}

func TestEffectiveGates(t *testing.T) {
	w := mustParse(t, sample)
	prod := w.EffectiveGates(ClassProd)
	if prod.MinObserve.Duration != 72*time.Hour || prod.MaxIncompleteHours != 2 || !prod.RequireTraffic {
		t.Fatalf("prod gates = %+v", prod)
	}
	dev := w.EffectiveGates(ClassDev)
	if dev.MinObserve.Duration != 24*time.Hour || dev.MaxTransitionShare != 0.1 {
		t.Fatalf("dev gates = %+v", dev)
	}
	emptyWS := mustParse(t, "clusters: []\n")
	if got := emptyWS.EffectiveGates(ClassDev); got != BuiltinGates {
		t.Fatalf("no gates configured must give BuiltinGates for dev, got %+v", got)
	}
	if got := emptyWS.EffectiveGates(ClassProd); got.MinObserve.Duration != BuiltinProdMinObserve {
		t.Fatalf("prod must default to %v, got %+v", BuiltinProdMinObserve, got)
	}
	lowered := mustParse(t, "clusters: []\ngates: {default: {minObserve: 1h}}\n")
	if got := lowered.EffectiveGates(ClassProd); got.MinObserve.Duration != BuiltinProdMinObserve {
		t.Fatalf("gates.default must not lower the prod window, got %v", got.MinObserve.Duration)
	}
}

func TestPathAndMatchPath(t *testing.T) {
	w := mustParse(t, sample)
	p, err := w.Path("dev-us", "shop", "CiliumNetworkPolicy", "api-ingress")
	if err != nil || p != "nomothetes/dev-us/shop/ciliumnetworkpolicy-api-ingress.yaml" {
		t.Fatalf("Path = %q, %v", p, err)
	}
	p, err = w.Path("prod-eu", "", "CiliumClusterwideNetworkPolicy", "deny-world")
	if err != nil || p != "nomothetes/prod-eu/_cluster/ciliumclusterwidenetworkpolicy-deny-world.yaml" {
		t.Fatalf("cluster Path = %q, %v", p, err)
	}
	info, ok := w.MatchPath("nomothetes/dev-us/shop/ciliumnetworkpolicy-api-ingress.yaml")
	if !ok || info != (PathInfo{Cluster: "dev-us", Namespace: "shop", Kind: "ciliumnetworkpolicy", Name: "api-ingress"}) {
		t.Fatalf("MatchPath = %+v %v", info, ok)
	}
	info, ok = w.MatchPath("nomothetes/prod-eu/_cluster/ciliumclusterwidenetworkpolicy-deny-world.yaml")
	if !ok || info.Namespace != "" || info.Kind != "ciliumclusterwidenetworkpolicy" {
		t.Fatalf("cluster MatchPath = %+v %v", info, ok)
	}
	for _, bad := range []string{"other/dev-us/shop/x-y.yaml", "nomothetes/dev-us/shop/x-y.yml", "nomothetes/dev-us/Shop/x-y.yaml"} {
		if _, ok := w.MatchPath(bad); ok {
			t.Errorf("MatchPath(%q) must fail", bad)
		}
	}
	if _, err := w.Path("dev-us", "Bad_NS", "CiliumNetworkPolicy", "x"); err == nil {
		t.Fatal("Path must reject an invalid namespace")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, FileName)
	if err := os.WriteFile(p, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := Load(p)
	if err != nil || len(w.Clusters) != 3 {
		t.Fatalf("Load = %+v, %v", w, err)
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil || !strings.Contains(err.Error(), "missing.yaml") {
		t.Fatalf("Load(missing) error = %v", err)
	}
}

func TestLiveClusterUID(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "9a02-uid"}})
	uid, err := LiveClusterUID(context.Background(), cs.CoreV1())
	if err != nil || uid != "9a02-uid" {
		t.Fatalf("LiveClusterUID = %q, %v", uid, err)
	}
	if _, err := LiveClusterUID(context.Background(), fake.NewSimpleClientset().CoreV1()); err == nil {
		t.Fatal("a missing kube-system namespace must be an error")
	}
}

func TestParseRejectsCaseFoldedKeys(t *testing.T) {
	cases := map[string]string{
		"case-folded duplicate": "clusters:\n- {name: a, context: a, class: dev, Class: prod, delivery: direct, clusterUID: u}\n",
		"hidden lowercase uid":  "clusters:\n- {name: a, context: a, class: dev, delivery: direct, clusterUID: u, clusteruid: v}\n",
		"lone upper-case uid":   "clusters:\n- {name: a, context: a, class: dev, delivery: direct, CLUSTERUID: u}\n",
		"lone case variant":     "clusters:\n- {name: a, context: a, class: dev, delivery: direct, clusterUID: u, Server: https://x.example}\n",
		"hidden gate":           "clusters: []\ngates: {prod: {minObserve: 72h, minobserve: 1h}}\n",
		"case-variant section":  "Clusters: []\n",
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: Parse should fail", name)
		}
	}
	w, err := Parse([]byte("clusters:\n- {name: \"123\", context: \"1\", class: dev, delivery: direct, clusterUID: \"42\"}\n"))
	if err != nil || w.Clusters[0].Name != "123" || w.Clusters[0].ClusterUID != "42" {
		t.Fatalf("quoted values that look like numbers must parse: %+v, %v", w, err)
	}
}

func TestParseRejectsLayoutOutsideRepository(t *testing.T) {
	const tail = "{cluster}/{namespace}/{kind}-{name}.yaml"
	// Each layout goes into a YAML double-quoted string, so \\, \x1b and \n
	// below are YAML escapes.
	for name, layout := range map[string]string{
		"parent":        "../" + tail,
		"grandparent":   "../../" + tail,
		"parent inside": "x/../" + tail,
		"current":       "./" + tail,
		"absolute":      "/srv/" + tail,
		"empty segment": "a//" + tail,
		"backslash":     `..\\` + tail,
		"colon":         "c:/" + tail,
		"escape":        `a\x1b/` + tail,
		"newline":       `a\n/` + tail,
		"bidi":          "a\U0000202E/" + tail,
		"space":         "my policies/" + tail,
		"stray brace":   "{Env}/" + tail,
	} {
		_, err := Parse([]byte("clusters: []\nlayout: \"" + layout + "\"\n"))
		if err == nil || !strings.Contains(err.Error(), "layout") {
			t.Errorf("%s: Parse must reject the layout, got %v", name, err)
		}
	}
	for _, layout := range []string{
		DefaultLayout,
		"gitops/policy/" + tail,
		tail,
		"Policies_v1.2/{cluster}/{namespace}/{kind}.{name}.yaml",
	} {
		w, err := Parse([]byte("clusters: []\nlayout: \"" + layout + "\"\n"))
		if err != nil {
			t.Errorf("layout %q must parse: %v", layout, err)
			continue
		}
		if p, err := w.Path("dev-us", "shop", "CiliumNetworkPolicy", "api"); err != nil || strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
			t.Errorf("layout %q: Path = %q, %v", layout, p, err)
		}
	}
}

func TestParseRejectsMoreThanOneDocument(t *testing.T) {
	const one = "clusters:\n- {name: a, context: a, class: dev, delivery: direct, clusterUID: u}\n"
	for name, doc := range map[string]string{
		"separator before waves": strings.Replace(sample, "waves:", "---\nwaves:", 1),
		"empty first document":   "---\n# note\n---\n" + one,
		"trailing separator":     one + "---\n",
		"document after end":     "clusters: []\n...\n" + one,
		"two flow mappings":      "{clusters: []}{clusters: []}",
		"two JSON objects":       "{\"clusters\": []}\n{\"clusters\": []}\n",
		"JSON then YAML":         "{\"clusters\": []}\nwaves: []\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil || !strings.Contains(err.Error(), "exactly one YAML document") {
			t.Errorf("%s: Parse must reject more than one document, got %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"leading separator": "---\n" + one,
		"end marker":        one + "...\n",
		"comment only":      "# nothing yet\n",
		"empty":             "",
	} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("%s: Parse must accept a single document: %v", name, err)
		}
	}
	if w := mustParse(t, "---\n"+sample); len(w.Waves) != 3 || len(w.Gates.BypassApprovers) != 1 {
		t.Fatalf("a leading separator must keep the document: %+v", w)
	}
}
