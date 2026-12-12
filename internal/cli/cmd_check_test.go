package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	crfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

var checkNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// checkInfo returns a fresh nomothetes-info for a Helm-installed Cilium 1.20.
func checkInfo(edit func(*nomoinfo.Info)) *nomoinfo.Info {
	info := &nomoinfo.Info{
		Schema:              nomoinfo.Schema,
		UpdatedAt:           checkNow.Add(-time.Minute),
		OperatorVersion:     "v0.0.1",
		ClusterUID:          "cluster-uid",
		Guard:               nomoinfo.Guard{State: nomoinfo.GuardGuarded},
		ProtectedNamespaces: []string{"kube-system", "nomothetes-system"},
		Families:            []string{"ciliumNamespaced"},
		Cilium: nomoinfo.Cilium{Version: "1.20.5", Namespace: "kube-system", Config: nomoinfo.CiliumConfig{
			EnableNonDefaultDenyPolicies: "true",
			EnablePolicy:                 "default",
			PolicyDefaultLocalCluster:    "true",
			ClusterName:                  "default",
		}},
	}
	if edit != nil {
		edit(info)
	}
	return info
}

func checkInfoCM(t *testing.T, info *nomoinfo.Info) *corev1.ConfigMap {
	t.Helper()
	cm, err := info.ToConfigMap(v1alpha1.DefaultNamespace)
	if err != nil {
		t.Fatal(err)
	}
	return cm
}

func checkObj(t *testing.T, doc string) *unstructured.Unstructured {
	t.Helper()
	j, err := yaml.YAMLToJSON([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{}
	if err := u.UnmarshalJSON(j); err != nil {
		t.Fatal(err)
	}
	return u
}

func checkCEP(ns, name string, id int64, labels ...string) *unstructured.Unstructured {
	all := append([]string{"k8s:io.kubernetes.pod.namespace=" + ns, "k8s:io.cilium.k8s.policy.cluster=default"}, labels...)
	ls := make([]any, len(all))
	for i, l := range all {
		ls[i] = l
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumEndpoint",
		"metadata": map[string]any{"namespace": ns, "name": name},
		"status":   map[string]any{"identity": map[string]any{"id": id, "labels": ls}},
	}}
}

// checkFixture describes the fake cluster a test runs against.
type checkFixture struct {
	core      []runtime.Object          // typed objects: the nomothetes-info ConfigMap, NetworkPolicies
	dynamic   []runtime.Object          // CiliumEndpoints, CNPs, CCNPs, tiered policies
	discovery []*metav1.APIResourceList // served network-policy-api kinds
	policies  []client.Object           // live ManagedPolicies
	errors    map[string]error          // list errors by resource name
	getErr    error                     // when set, every controller-runtime Get fails with it
}

func (f checkFixture) kube(t *testing.T) *Kube {
	t.Helper()
	scheme, err := Scheme()
	if err != nil {
		t.Fatal(err)
	}
	listKinds := map[schema.GroupVersionResource]string{
		checkCEPGVR:                                "CiliumEndpointList",
		kinds.CiliumNetworkPolicy.GVR():            "CiliumNetworkPolicyList",
		kinds.CiliumClusterwideNetworkPolicy.GVR(): "CiliumClusterwideNetworkPolicyList",
	}
	for _, rl := range f.discovery {
		gv, err := schema.ParseGroupVersion(rl.GroupVersion)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rl.APIResources {
			listKinds[gv.WithResource(r.Name)] = r.Kind + "List"
		}
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, f.dynamic...)
	for resource, e := range f.errors {
		dyn.PrependReactor("list", resource, func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, e })
	}
	cs := k8sfake.NewClientset(f.core...)
	cs.Resources = f.discovery // what the fake discovery client serves
	cb := crfake.NewClientBuilder().WithScheme(scheme).WithObjects(f.policies...)
	if f.getErr != nil {
		cb = cb.WithInterceptorFuncs(interceptor.Funcs{
			Get: func(context.Context, client.WithWatch, client.ObjectKey, client.Object, ...client.GetOption) error {
				return f.getErr
			},
		})
	}
	return &Kube{
		Context:   "test-ctx",
		Server:    "https://127.0.0.1:6443",
		Client:    cb.Build(),
		Clientset: cs,
		Dynamic:   dyn,
		Warnings:  &WarningCollector{},
	}
}

// tieredServed is a discovery entry that serves one network-policy-api kind.
func tieredServed(version, resource, kind string) *metav1.APIResourceList {
	return &metav1.APIResourceList{
		GroupVersion: "policy.networking.k8s.io/" + version,
		APIResources: []metav1.APIResource{{Name: resource, Kind: kind}},
	}
}

// standardFixture is a cluster with nomothetes-info, two endpoints in shop,
// and ClusterNetworkPolicy served with no objects.
func standardFixture(t *testing.T) checkFixture {
	return checkFixture{
		core: []runtime.Object{checkInfoCM(t, checkInfo(nil))},
		dynamic: []runtime.Object{
			checkCEP("shop", "api-1", 1001, "k8s:app=api"),
			checkCEP("shop", "web-1", 1002, "k8s:app=web"),
		},
		discovery: []*metav1.APIResourceList{tieredServed("v1alpha2", "clusternetworkpolicies", "ClusterNetworkPolicy")},
	}
}

func checkDocs(t *testing.T, content string) ([]manifest.Document, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	docs, err := manifest.ReadPaths([]string{p})
	if err != nil {
		t.Fatal(err)
	}
	return docs, p
}

func testCheckApp() *App {
	a := NewApp(strings.NewReader(""), &strings.Builder{}, &strings.Builder{})
	a.Now = func() time.Time { return checkNow }
	return a
}

func checkCodes(fs []findings.Finding) []findings.Code {
	var out []findings.Code
	for _, f := range fs {
		out = append(out, f.Code)
	}
	slices.Sort(out)
	return out
}

const apiIngressMP = `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api-ingress, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api-ingress}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress:
      - fromEndpoints: [{matchLabels: {app: web}}]
        toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func TestRunCheckFirstPolicy(t *testing.T) {
	docs, path := checkDocs(t, apiIngressMP)
	an, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || an.Flips[0].Endpoint.Name != "api-1" || an.Flips[0].Direction != "ingress" || an.Flips[0].Before || !an.Flips[0].After {
		t.Fatalf("flips = %+v", an.Flips)
	}
	if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{findings.CNP001}) {
		t.Fatalf("findings = %v", got)
	}
	f := an.Findings[0]
	want := findings.Observed{File: path, Kind: "ManagedPolicy", Namespace: "shop", Name: "api-ingress",
		Detail: "1 endpoint-directions turn default-deny (ingress 1, egress 0)"}
	if f.Observed != want || f.Line != 1 {
		t.Fatalf("CNP-001 = %+v line %d, want %+v line 1", f.Observed, f.Line, want)
	}
}

func TestRunCheckCannotEvaluate(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*checkFixture)
		want   findings.Code
		detail string
	}{
		{"no nomothetes-info", func(f *checkFixture) { f.core = nil }, findings.EVAL004, "not found"},
		// No Nomothetes CRDs: the REST mapper has no ManagedPolicy kind, so the
		// live-object Get fails with NoKindMatchError, not NotFound.
		{"Nomothetes not installed (no CRDs)", func(f *checkFixture) {
			f.core = nil
			f.getErr = &meta.NoKindMatchError{GroupKind: v1alpha1.GroupVersion.WithKind(v1alpha1.KindManagedPolicy).GroupKind(), SearchedVersions: []string{v1alpha1.GroupVersion.Version}}
		}, findings.EVAL004, "not found"},
		{"stale nomothetes-info", func(f *checkFixture) {
			f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.UpdatedAt = checkNow.Add(-time.Hour) }))}
		}, findings.EVAL004, "operator may be down"},
		{"policy enforcement always", func(f *checkFixture) {
			f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.Cilium.Config.EnablePolicy = "always" }))}
		}, findings.EVAL003, "enable-policy"},
		{"endpoint CRD disabled", func(f *checkFixture) {
			f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.Cilium.Config.DisableEndpointCRD = "true" }))}
		}, findings.EVAL002, "disable-endpoint-crd"},
		{"CiliumEndpoints not served", func(f *checkFixture) {
			f.errors = map[string]error{"ciliumendpoints": apierrors.NewNotFound(schema.GroupResource{Resource: "ciliumendpoints"}, "")}
		}, findings.EVAL002, "not served"},
		{"CiliumEndpoints unreadable", func(f *checkFixture) {
			f.errors = map[string]error{"ciliumendpoints": apierrors.NewForbidden(schema.GroupResource{Resource: "ciliumendpoints"}, "", nil)}
		}, findings.EVAL002, "forbidden"},
		{"an AdminNetworkPolicy exists", func(f *checkFixture) {
			f.discovery = append(f.discovery, tieredServed("v1alpha1", "adminnetworkpolicies", "AdminNetworkPolicy"))
			f.dynamic = append(f.dynamic, checkObj(t, `{apiVersion: policy.networking.k8s.io/v1alpha1, kind: AdminNetworkPolicy, metadata: {name: a}}`))
		}, findings.EVAL001, ""},
		{"a ClusterNetworkPolicy exists at a version check has never seen", func(f *checkFixture) {
			f.discovery = []*metav1.APIResourceList{tieredServed("v1beta1", "clusternetworkpolicies", "ClusterNetworkPolicy")}
			f.dynamic = append(f.dynamic, checkObj(t, `{apiVersion: policy.networking.k8s.io/v1beta1, kind: ClusterNetworkPolicy, metadata: {name: c}}`))
		}, findings.EVAL001, ""},
		{"ClusterNetworkPolicy unreadable", func(f *checkFixture) {
			f.errors = map[string]error{"clusternetworkpolicies": apierrors.NewForbidden(schema.GroupResource{Resource: "clusternetworkpolicies"}, "", nil)}
		}, findings.EVAL001, "forbidden"},
	}
	for _, c := range cases {
		f := standardFixture(t)
		c.edit(&f)
		docs, _ := checkDocs(t, apiIngressMP)
		an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{c.want}) {
			t.Errorf("%s: findings = %v, want [%s] only", c.name, got, c.want)
			continue
		}
		if !strings.Contains(an.Findings[0].Observed.Detail, c.detail) {
			t.Errorf("%s: detail %q lacks %q", c.name, an.Findings[0].Observed.Detail, c.detail)
		}
		if len(an.Flips) != 0 || findings.ExitCode(an.Findings, findings.FailOnBlocking) != 3 {
			t.Errorf("%s: flips %+v; must evaluate nothing and exit 3", c.name, an.Flips)
		}
		// runCheck applies no consent. plan applies --accept (M0.07): the
		// consent inconclusive must clear every cannot-evaluate result, which
		// still exits 3 (design §16.3 item 4).
		accepted := findings.ApplyConsents(an.Findings, []findings.Consent{findings.ConsentInconclusive})
		if an.Findings[0].Consented || findings.Cleared(an.Findings, findings.FailOnBlocking) ||
			!findings.Cleared(accepted, findings.FailOnBlocking) || findings.ExitCode(accepted, findings.FailOnBlocking) != 3 {
			t.Errorf("%s: %s must be unconsented here, cleared by --accept inconclusive, and still exit 3", c.name, c.want)
		}
	}
}

func TestRunCheckEnvironmentErrors(t *testing.T) {
	listFails := func(resource string, err error) func(*checkFixture) {
		return func(f *checkFixture) { f.errors = map[string]error{resource: err} }
	}
	// A nomothetes-info that FromConfigMap cannot read is not EVAL-004:
	// another schema is CLI/operator skew outside N and N-1 (design §10),
	// which no consent clears (design §16.3 item 4). T17 pins the schema case.
	infoReads := func(raw string) func(*checkFixture) {
		return func(f *checkFixture) {
			cm := checkInfoCM(t, checkInfo(nil))
			cm.Data[nomoinfo.DataKey] = raw
			f.core = []runtime.Object{cm}
		}
	}
	cases := map[string]func(*checkFixture){
		"Cilium not installed":               listFails("ciliumnetworkpolicies", apierrors.NewNotFound(schema.GroupResource{Resource: "ciliumnetworkpolicies"}, "")),
		"endpoints list fails":               listFails("ciliumendpoints", apierrors.NewServiceUnavailable("apiserver is shutting down")),
		"tiered kind list fails":             listFails("clusternetworkpolicies", apierrors.NewServiceUnavailable("apiserver is shutting down")),
		"policies forbidden to see":          listFails("ciliumclusterwidenetworkpolicies", apierrors.NewForbidden(schema.GroupResource{Resource: "ciliumclusterwidenetworkpolicies"}, "", nil)),
		"nomothetes-info is not JSON":        infoReads("{"),
		"nomothetes-info has another schema": infoReads(`{"schema":"nomothetes.io/info/v2"}`),
	}
	for name, edit := range cases {
		f := standardFixture(t)
		edit(&f)
		docs, _ := checkDocs(t, apiIngressMP)
		an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
		if err == nil || exitcode.Code(err) != exitcode.Environment {
			t.Errorf("%s: runCheck must fail with an environment error (exit 4), got %v", name, err)
		}
		if an != nil && len(an.Findings) > 0 {
			t.Errorf("%s: an environment error must come with no findings, got %v", name, checkCodes(an.Findings))
		}
	}
}

func TestRunCheckCandidateWidening(t *testing.T) {
	f := standardFixture(t)
	f.dynamic = append(f.dynamic,
		checkCEP("shop", "db-1", 1003, "k8s:app=db"),
		checkObj(t, `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: api-ingress
  namespace: shop
  labels: {app.kubernetes.io/managed-by: nomothetes, policy.nomothetes.io/owner: shop.api-ingress}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`))
	mp := &v1alpha1.ManagedPolicy{}
	mp.Name, mp.Namespace, mp.UID = "api-ingress", "shop", "6f1c2a7e-0000-4000-8000-000000000001"
	f.policies = []client.Object{mp}
	docs, _ := checkDocs(t, `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api-ingress, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api-ingress}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api-ingress}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{fromEndpoints: [{matchLabels: {app: web}}, {matchLabels: {app: db}}]}]
`)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 0 {
		t.Fatalf("an unchanged resource flips nothing: %+v", an.Flips)
	}
	if len(an.Widening) != 1 || an.Widening[0].Endpoint.Name != "api-1" || !strings.HasPrefix(an.Widening[0].Candidate, "api-ingress-nmt-c") {
		t.Fatalf("widening = %+v", an.Widening)
	}
	if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{findings.CNP011}) || an.Findings[0].Observed.Name != "api-ingress" {
		t.Fatalf("findings = %+v", an.Findings)
	}
}

func TestRunCheckRemovingTheResourceFlipsBack(t *testing.T) {
	f := standardFixture(t)
	f.dynamic = append(f.dynamic, checkObj(t, `
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: api-ingress
  namespace: shop
  labels: {app.kubernetes.io/managed-by: nomothetes, policy.nomothetes.io/owner: shop.api-ingress}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`))
	docs, _ := checkDocs(t, `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: api-ingress, namespace: shop}
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || an.Flips[0].Endpoint.Name != "api-1" || !an.Flips[0].Before || an.Flips[0].After {
		t.Fatalf("the owned primary is replaced, so api-1 flips back: %+v", an.Flips)
	}
}

func TestRunCheckRawCiliumPolicy(t *testing.T) {
	docs, _ := checkDocs(t, `apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: api, namespace: shop}
spec:
  endpointSelector: {matchLabels: {app: api}}
  ingress: [{fromEndpoints: [{matchLabels: {app: web}}]}]
`)
	an, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || len(an.Findings) != 1 || an.Findings[0].Observed.Kind != "CiliumNetworkPolicy" {
		t.Fatalf("flips %+v findings %+v", an.Flips, an.Findings)
	}
}

func TestRunCheckUsageErrors(t *testing.T) {
	const cnpRes = `{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, spec: {endpointSelector: {}, ingress: [{}]}}`
	const ccnpRes = `{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, spec: {endpointSelector: {}, ingress: [{}]}}`
	cases := map[string]struct{ doc, want string }{
		"MP without a namespace": {`{apiVersion: policy.nomothetes.io/v1alpha1, kind: ManagedPolicy, metadata: {name: a}, spec: {resource: ` + cnpRes + `}}`,
			"needs metadata.namespace"},
		"MP without a name": {`{apiVersion: policy.nomothetes.io/v1alpha1, kind: ManagedPolicy, metadata: {namespace: shop}, spec: {resource: ` + cnpRes + `}}`,
			"needs metadata.name"},
		"CMP with a namespace": {`{apiVersion: policy.nomothetes.io/v1alpha1, kind: ClusterManagedPolicy, metadata: {name: a, namespace: shop}, spec: {resource: ` + ccnpRes + `}}`,
			"must not set metadata.namespace"},
		"raw CNP without a namespace": {`{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: api}, spec: {endpointSelector: {}, ingress: [{}]}}`,
			"needs metadata.namespace"},
		"raw CNP without a name": {`{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {namespace: shop}, spec: {endpointSelector: {}, ingress: [{}]}}`,
			"needs metadata.name"},
	}
	for name, c := range cases {
		docs, _ := checkDocs(t, c.doc)
		_, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
		if err == nil || exitcode.Code(err) != exitcode.Usage || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v; want a usage error (exit 2) mentioning %q", name, err, c.want)
		}
	}
}

func TestRunCheckDocumentFindings(t *testing.T) {
	docs, path := checkDocs(t, `key: [unclosed
---
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: fin, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: fin, finalizers: [x]}
    spec: {endpointSelector: {}, ingress: [{}]}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: ignored, namespace: shop}
`)
	an, err := runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkCodes(an.Findings); !slices.Equal(got, []findings.Code{findings.SPEC001, findings.SPEC003}) {
		t.Fatalf("findings = %v", got)
	}
	for _, f := range an.Findings {
		if f.Observed.File != path || f.Line == 0 {
			t.Errorf("%s must point at the file and line: %+v", f.Code, f)
		}
	}
}

func TestRunCheckL7TypeFindings(t *testing.T) {
	kafka := `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: k, namespace: shop}
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress:
      - toPorts: [{ports: [{port: "9092", protocol: TCP}], rules: {kafka: [{topic: orders}]}}]
`
	f := standardFixture(t)
	f.core = []runtime.Object{checkInfoCM(t, checkInfo(func(i *nomoinfo.Info) { i.Cilium.Version = "1.19.11" }))}
	docs, _ := checkDocs(t, kafka)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(checkCodes(an.Findings), findings.CNP014) {
		t.Fatalf("Cilium 1.19: findings = %v, want CNP-014", checkCodes(an.Findings))
	}
	// On 1.20 the renderer may refuse Kafka itself (SPEC-003); either way it blocks.
	an, err = runCheck(context.Background(), testCheckApp(), standardFixture(t).kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	got := checkCodes(an.Findings)
	if !slices.Contains(got, findings.CNP013) && !slices.Contains(got, findings.SPEC003) {
		t.Fatalf("Cilium 1.20: findings = %v, want CNP-013 or SPEC-003", got)
	}
}

func TestRunCheckSkipsEndpointsWithoutIdentity(t *testing.T) {
	f := standardFixture(t)
	starting := checkCEP("shop", "api-2", 0, "k8s:app=api")
	unstructured.RemoveNestedField(starting.Object, "status")
	f.dynamic = append(f.dynamic, starting)
	docs, _ := checkDocs(t, apiIngressMP)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if len(an.Flips) != 1 || an.Flips[0].Endpoint.Name != "api-1" {
		t.Fatalf("flips = %+v", an.Flips)
	}
}

func TestRunCheckCountsNetworkPolicies(t *testing.T) {
	f := standardFixture(t)
	f.core = append(f.core, &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "api-deny", Namespace: "shop"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		},
	})
	docs, _ := checkDocs(t, apiIngressMP)
	an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
	if err != nil {
		t.Fatal(err)
	}
	if !an.Before[0].IngressDefaultDeny || len(an.Flips) != 0 || len(an.Findings) != 0 {
		t.Fatalf("api-1 is already ingress default-deny through the NetworkPolicy: before %+v flips %+v findings %+v", an.Before, an.Flips, an.Findings)
	}
}

// TestRunCheckInfoSkew pins design §10's N and N−1 skew support where check
// depends on it. A newer operator adds fields to nomothetes-info (M0.04 adds
// queryApiExposure, M1 adds recorder fields). This nomo must ignore them and
// evaluate. Another schema is skew outside N and N−1: an environment error
// (exit 4), not a finding, so no consent can clear it (design §16.3 item 4).
func TestRunCheckInfoSkew(t *testing.T) {
	v1 := checkInfoCM(t, checkInfo(nil)).Data[nomoinfo.DataKey]
	cases := []struct {
		name   string
		raw    string
		want   []findings.Code // nil: runCheck must return an environment error
		flips  int
		exit   int
		errHas string
	}{
		{"a field from a newer operator", strings.TrimSuffix(v1, "}") + `,"addedByANewerOperator":{"enabled":true}}`,
			[]findings.Code{findings.CNP001}, 1, 1, ""},
		{"another schema", strings.Replace(v1, nomoinfo.Schema, "nomothetes.io/info/v2", 1),
			nil, 0, exitcode.Environment, `"nomothetes.io/info/v2"`},
	}
	for _, c := range cases {
		f := standardFixture(t)
		cm := checkInfoCM(t, checkInfo(nil))
		cm.Data[nomoinfo.DataKey] = c.raw
		f.core = []runtime.Object{cm}
		docs, _ := checkDocs(t, apiIngressMP)
		an, err := runCheck(context.Background(), testCheckApp(), f.kube(t), docs)
		if c.want == nil {
			if err == nil {
				t.Errorf("%s: findings = %v; want an environment error (exit 4) that no consent clears", c.name, checkCodes(an.Findings))
			} else if exitcode.Code(err) != c.exit || !strings.Contains(err.Error(), c.errHas) {
				t.Errorf("%s: error %q exits %d; want exit %d and %s", c.name, err, exitcode.Code(err), c.exit, c.errHas)
			}
			// An environment error is not a finding (design §16.3 item 4),
			// so it must not also carry findings that a consent could clear.
			if err != nil && an != nil && len(an.Findings) > 0 {
				t.Errorf("%s: an environment error must come with a nil analysis or no findings, got %v", c.name, checkCodes(an.Findings))
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := checkCodes(an.Findings); !slices.Equal(got, c.want) {
			t.Errorf("%s: findings = %v, want %v; findings: %+v", c.name, got, c.want, an.Findings)
			continue
		}
		if len(an.Flips) != c.flips || findings.ExitCode(an.Findings, findings.FailOnBlocking) != c.exit {
			t.Errorf("%s: flips = %+v, want %d; exit must be %d", c.name, an.Flips, c.flips, c.exit)
		}
	}
}
