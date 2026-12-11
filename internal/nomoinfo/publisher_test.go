package nomoinfo

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/nomothetes/nomothetes/internal/opconfig"
)

var testNow = time.Date(2026, 12, 1, 10, 0, 30, 0, time.UTC)

const cnpSpecYAML = `endpointSelector:
  matchLabels:
    app.kubernetes.io/name: nomothetes
ingress:
- fromEntities: ["kube-apiserver"]
  toPorts:
  - ports:
    - port: "8080"
      protocol: TCP
`

// testCilium is what M0.03's Cilium facts report on a shadow-safe cluster
// whose validator is switched off in the cilium-operator args.
var testCilium = Cilium{
	Version:   "1.20.5",
	Namespace: "kube-system",
	Config: CiliumConfig{
		EnableNonDefaultDenyPolicies: "true",
		EnablePolicy:                 "default",
		ClusterName:                  "kind",
		ValidateNetworkPolicy:        "false",
	},
	OperatorLeaseHeld: true,
}

func mapper(withANP bool) meta.RESTMapper {
	anp := schema.GroupVersionKind{Group: "policy.networking.k8s.io", Version: "v1alpha1", Kind: "AdminNetworkPolicy"}
	m := meta.NewDefaultRESTMapper([]schema.GroupVersion{anp.GroupVersion()})
	m.Add(cnpGVK, meta.RESTScopeNamespace)
	m.Add(schema.GroupVersionKind{Version: "v1", Kind: "ConfigMap"}, meta.RESTScopeNamespace)
	m.Add(schema.GroupVersionKind{Version: "v1", Kind: "Namespace"}, meta.RESTScopeRoot)
	if withANP {
		m.Add(anp, meta.RESTScopeRoot)
	}
	return m
}

func operatorCNP(spec map[string]any, valid string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": OperatorNetworkPolicyName, "namespace": "nomothetes-system"},
		"spec":     spec,
		"status":   map[string]any{"conditions": []any{map[string]any{"type": "Valid", "status": valid}}},
	}}
	u.SetGroupVersionKind(cnpGVK)
	return u
}

func clusterObjects() []client.Object {
	return []client.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: "ks-uid"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: Name, Namespace: "nomothetes-system"}},
	}
}

func newTestPublisher(t *testing.T, objs []client.Object, withANP bool, cnpFile string) (*Publisher, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(s).WithRESTMapper(mapper(withANP)).WithObjects(objs...).Build()
	p := NewPublisher(PublisherOptions{
		Client: c, Reader: c, Mapper: mapper(withANP), Config: opconfig.Default(),
		Guard:                     func(context.Context) (Guard, error) { return Guard{State: GuardGuarded}, nil },
		Cilium:                    func(context.Context) (Cilium, error) { return testCilium, nil },
		OperatorVersion:           "v0.0.1",
		ExpectedNetworkPolicyPath: cnpFile,
		Now:                       func() time.Time { return testNow },
	})
	return p, c
}

func writeExpected(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), OperatorNetworkPolicyKey)
	if err := os.WriteFile(p, []byte(cnpSpecYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func expectedSpec() map[string]any {
	return map[string]any{
		"endpointSelector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "nomothetes"}},
		"ingress": []any{map[string]any{
			"fromEntities": []any{"kube-apiserver"},
			"toPorts":      []any{map[string]any{"ports": []any{map[string]any{"port": "8080", "protocol": "TCP"}}}},
		}},
	}
}

func TestPublishOnceWritesInfo(t *testing.T) {
	objs := append(clusterObjects(), operatorCNP(expectedSpec(), "True"))
	p, c := newTestPublisher(t, objs, true, writeExpected(t))
	if err := p.PublishOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "nomothetes-system", Name: Name}, cm); err != nil {
		t.Fatal(err)
	}
	info, err := FromConfigMap(cm)
	if err != nil {
		t.Fatal(err)
	}
	switch {
	case info.ClusterUID != "ks-uid", info.OperatorVersion != "v0.0.1", !info.UpdatedAt.Equal(testNow.Truncate(time.Second)):
		t.Fatalf("identity fields: %+v", info)
	case info.Guard.State != GuardGuarded:
		t.Fatalf("guard: %+v", info.Guard)
	case !slices.Equal(info.ProtectedNamespaces, []string{"kube-system", "nomothetes-system"}) || !slices.Equal(info.Families, []string{"ciliumNamespaced"}):
		t.Fatalf("config fields: %+v", info)
	case info.Cilium != testCilium:
		t.Fatalf("cilium = %+v, want %+v", info.Cilium, testCilium)
	case !info.Capabilities.NetworkPolicyAPIPresent || info.Capabilities.VisibilityTested:
		t.Fatalf("capabilities: %+v", info.Capabilities)
	case info.QueryAPIExposure != ExposureRestricted:
		t.Fatalf("exposure = %s", info.QueryAPIExposure)
	}
}

func TestCollectWithNothingToRead(t *testing.T) {
	objs := []client.Object{&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: Name, Namespace: "nomothetes-system"}}}
	p, _ := newTestPublisher(t, objs, false, filepath.Join(t.TempDir(), "absent"))
	p.o.Cilium = nil
	info := p.Collect(context.Background())
	if info.ClusterUID != "" || info.Cilium.Version != "unknown" || info.Cilium.Namespace != "kube-system" || info.Cilium.OperatorLeaseHeld ||
		info.Cilium.Config.ShadowSafe() || info.Capabilities.NetworkPolicyAPIPresent || info.QueryAPIExposure != ExposureUnknown {
		t.Fatalf("Collect on an empty cluster = %+v", info)
	}
}

// A Cilium read error is logged; the facts returned with it are still
// published: here a known version and a held lease, while cilium-config
// could not be read.
func TestCiliumErrorStillPublishes(t *testing.T) {
	p, c := newTestPublisher(t, clusterObjects(), false, "")
	known := Cilium{Version: "1.18.17", Namespace: "kube-system", OperatorLeaseHeld: true}
	p.o.Cilium = func(context.Context) (Cilium, error) {
		return known, errors.New("configmaps \"cilium-config\" is forbidden")
	}
	if err := p.PublishOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(context.Background(), client.ObjectKey{Namespace: "nomothetes-system", Name: Name}, cm); err != nil {
		t.Fatal(err)
	}
	info, err := FromConfigMap(cm)
	if err != nil {
		t.Fatal(err)
	}
	if info.Cilium != known {
		t.Fatalf("published cilium = %+v, want %+v", info.Cilium, known)
	}
}

func TestVisibilityTestedFollowsTheCiliumMinor(t *testing.T) {
	VisibilityTested[20] = true
	t.Cleanup(func() { delete(VisibilityTested, 20) })
	p, _ := newTestPublisher(t, clusterObjects(), false, "")
	if !p.Collect(context.Background()).Capabilities.VisibilityTested {
		t.Fatal("Cilium 1.20 is marked tested")
	}
	p.o.Cilium = nil
	if p.Collect(context.Background()).Capabilities.VisibilityTested {
		t.Fatal("an unknown Cilium version is never tested")
	}
}

func TestPublishOnceNeedsTheChartConfigMap(t *testing.T) {
	p, _ := newTestPublisher(t, nil, false, "")
	if err := p.PublishOnce(context.Background()); err == nil {
		t.Fatal("PublishOnce must fail when nomothetes-info does not exist (it never creates it)")
	}
}

func TestExposure(t *testing.T) {
	changed := expectedSpec()
	changed["ingress"] = []any{map[string]any{"fromEntities": []any{"world"}}}
	// Cilium enforces spec and every entry of specs together; the chart's
	// copy holds spec only.
	widenedSpecs := operatorCNP(expectedSpec(), "True")
	widenedSpecs.Object["specs"] = []any{map[string]any{
		"endpointSelector": map[string]any{},
		"ingress":          []any{map[string]any{"fromEntities": []any{"world"}}},
	}}
	cases := map[string]struct {
		cnp  client.Object
		file bool
		want Exposure
	}{
		"restricted":      {operatorCNP(expectedSpec(), "True"), true, ExposureRestricted},
		"invalid":         {operatorCNP(expectedSpec(), "False"), true, ExposureUnrestricted},
		"widened":         {operatorCNP(changed, "True"), true, ExposureUnrestricted},
		"widened specs":   {widenedSpecs, true, ExposureUnrestricted},
		"missing CNP":     {nil, true, ExposureUnrestricted},
		"policy disabled": {operatorCNP(expectedSpec(), "True"), false, ExposureUnrestricted},
	}
	for name, c := range cases {
		objs := clusterObjects()
		if c.cnp != nil {
			objs = append(objs, c.cnp)
		}
		file := filepath.Join(t.TempDir(), "absent")
		if c.file {
			file = writeExpected(t)
		}
		p, _ := newTestPublisher(t, objs, false, file)
		if got := p.exposure(context.Background(), "default"); got != c.want {
			t.Errorf("%s: exposure = %s, want %s", name, got, c.want)
		}
	}
}

// cilium-config enable-policy decides whether Cilium enforces the CNP at all.
// Cilium 1.18.17 trims and lowercases the value and knows default (also when
// the key is absent), always and never (pkg/option/config.go,
// pkg/option/runtime_options.go). never enforces nothing; a value Cilium does
// not know is Unknown.
func TestExposureFollowsEnablePolicy(t *testing.T) {
	cases := map[string]Exposure{
		"":         ExposureRestricted,
		"default":  ExposureRestricted,
		"always":   ExposureRestricted,
		"Always":   ExposureRestricted,
		"never":    ExposureUnrestricted,
		"NEVER":    ExposureUnrestricted,
		" never\n": ExposureUnrestricted,
		"false":    ExposureUnknown,
		"disabled": ExposureUnknown,
		"never ok": ExposureUnknown,
	}
	for value, want := range cases {
		objs := append(clusterObjects(), operatorCNP(expectedSpec(), "True"))
		p, _ := newTestPublisher(t, objs, false, writeExpected(t))
		if got := p.exposure(context.Background(), value); got != want {
			t.Errorf("enable-policy %q: exposure = %s, want %s", value, got, want)
		}
	}
}

// enable-policy is decided before the CNP rules: never is Unrestricted even
// where the CNP check would be Unknown, and a value Cilium does not know is
// Unknown even where the CNP check would be Unrestricted.
func TestExposureEnablePolicyAndTheCNPRules(t *testing.T) {
	unreadable := filepath.Join(t.TempDir(), "dir")
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	p, _ := newTestPublisher(t, clusterObjects(), false, unreadable)
	if got := p.exposure(context.Background(), "never"); got != ExposureUnrestricted {
		t.Errorf("never with an unreadable expected spec: exposure = %s, want %s", got, ExposureUnrestricted)
	}
	widened := expectedSpec()
	widened["ingress"] = []any{map[string]any{"fromEntities": []any{"world"}}}
	cases := map[string]struct {
		cnp  client.Object
		file bool
	}{
		"missing CNP":     {nil, true},
		"invalid":         {operatorCNP(expectedSpec(), "False"), true},
		"widened":         {operatorCNP(widened, "True"), true},
		"policy disabled": {operatorCNP(expectedSpec(), "True"), false},
	}
	for name, c := range cases {
		objs := clusterObjects()
		if c.cnp != nil {
			objs = append(objs, c.cnp)
		}
		file := filepath.Join(t.TempDir(), "absent")
		if c.file {
			file = writeExpected(t)
		}
		p, _ = newTestPublisher(t, objs, false, file)
		if got := p.exposure(context.Background(), "disabled"); got != ExposureUnknown {
			t.Errorf("unknown value, %s: exposure = %s, want %s", name, got, ExposureUnknown)
		}
	}
}

// Collect passes the enable-policy it published to the exposure check.
func TestCollectExposureUsesEnablePolicy(t *testing.T) {
	objs := append(clusterObjects(), operatorCNP(expectedSpec(), "True"))
	p, _ := newTestPublisher(t, objs, false, writeExpected(t))
	c := testCilium
	c.Config.EnablePolicy = "never"
	p.o.Cilium = func(context.Context) (Cilium, error) { return c, nil }
	if got := p.Collect(context.Background()).QueryAPIExposure; got != ExposureUnrestricted {
		t.Fatalf("enable-policy never: exposure = %s, want %s", got, ExposureUnrestricted)
	}
}

// The exposure is Unknown whenever the operator has no enable-policy read
// from a cilium-config it found, here with a CNP that is otherwise
// Restricted: no Cilium facts, or an error that wraps ErrCiliumConfigNotRead
// (cilium-config unreadable or not found). A Cilium error that leaves
// cilium-config read, and a cilium-config without the key, keep the CNP rules.
func TestCollectExposureNeedsEnablePolicyRead(t *testing.T) {
	notRead := fmt.Errorf("%w from namespace kube-system", ErrCiliumConfigNotRead)
	zeroed := Cilium{Version: "1.20.5", Namespace: "kube-system", OperatorLeaseHeld: true}
	noKey := testCilium
	noKey.Config.EnablePolicy = ""
	facts := func(c Cilium, err error) CiliumFunc {
		return func(context.Context) (Cilium, error) { return c, err }
	}
	cases := map[string]struct {
		cilium CiliumFunc
		want   Exposure
	}{
		"no Cilium facts":          {nil, ExposureUnknown},
		"cilium-config unreadable": {facts(zeroed, errors.Join(errors.New(`configmaps "cilium-config" is forbidden`), notRead)), ExposureUnknown},
		"no cilium-config":         {facts(zeroed, notRead), ExposureUnknown},
		"last value within grace":  {facts(testCilium, errors.New("reading cilium-config (failing for 20s): timeout")), ExposureRestricted},
		"DaemonSet unreadable":     {facts(testCilium, errors.New(`daemonsets.apps "cilium" is forbidden`)), ExposureRestricted},
		"no enable-policy key":     {facts(noKey, nil), ExposureRestricted},
	}
	for name, c := range cases {
		objs := append(clusterObjects(), operatorCNP(expectedSpec(), "True"))
		p, _ := newTestPublisher(t, objs, false, writeExpected(t))
		p.o.Cilium = c.cilium
		if got := p.Collect(context.Background()).QueryAPIExposure; got != c.want {
			t.Errorf("%s: exposure = %s, want %s", name, got, c.want)
		}
	}
}

func TestGuardFailureIsMissing(t *testing.T) {
	p, _ := newTestPublisher(t, clusterObjects(), false, "")
	p.o.Guard = func(context.Context) (Guard, error) { return Guard{}, errors.New("boom") }
	if g := p.guard(context.Background()); g.State != GuardMissing {
		t.Fatalf("guard = %+v", g)
	}
}

func TestPublisherRunsOnTheLeaderOnly(t *testing.T) {
	if !NewPublisher(PublisherOptions{}).NeedLeaderElection() {
		t.Fatal("the publisher must need leader election")
	}
}
