package chart

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/chartgen"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

func deployment(t *testing.T, objs []*unstructured.Unstructured) *appsv1.Deployment {
	t.Helper()
	d := &appsv1.Deployment{}
	fromU(t, mustFind(t, objs, "Deployment", "nomothetes-operator"), d)
	return d
}

func TestDeploymentIsHardened(t *testing.T) {
	d := deployment(t, mustRender(t))
	if *d.Spec.Replicas != 1 || d.Spec.Strategy.Type != appsv1.RecreateDeploymentStrategyType {
		t.Fatalf("replicas %d, strategy %s", *d.Spec.Replicas, d.Spec.Strategy.Type)
	}
	pod := d.Spec.Template.Spec
	if pod.ServiceAccountName != "nomothetes-operator" || pod.HostNetwork || pod.HostPID || pod.HostIPC {
		t.Fatalf("pod spec: %+v", pod)
	}
	psc := pod.SecurityContext
	if psc == nil || !*psc.RunAsNonRoot || *psc.RunAsUser != 65532 || psc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("pod securityContext: %+v", psc)
	}
	if len(pod.Containers) != 1 {
		t.Fatalf("containers: %d", len(pod.Containers))
	}
	c := pod.Containers[0]
	sc := c.SecurityContext
	if sc == nil || *sc.AllowPrivilegeEscalation || !*sc.ReadOnlyRootFilesystem || !*sc.RunAsNonRoot ||
		!slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(sc.Capabilities.Add) != 0 {
		t.Fatalf("container securityContext: %+v", sc)
	}
	for _, v := range pod.Volumes {
		if v.HostPath != nil {
			t.Fatalf("volume %s is a hostPath", v.Name)
		}
	}
	wantArgs := []string{"--config=/etc/nomothetes/config.yaml", "--health-probe-bind-address=:8081", "--metrics-bind-address=:8082"}
	if !slices.Equal(c.Args, wantArgs) {
		t.Fatalf("args = %v, want %v", c.Args, wantArgs)
	}
	if c.Image != "ghcr.io/nomothetes/nomothetes-operator:dev" {
		t.Fatalf("image = %s", c.Image)
	}
	for k, v := range d.Spec.Selector.MatchLabels {
		if d.Spec.Template.Labels[k] != v {
			t.Fatalf("selector %s=%s does not match the pod labels %v", k, v, d.Spec.Template.Labels)
		}
	}
	if d.Spec.Template.Annotations["checksum/config"] == "" {
		t.Fatal("the pod must restart when nomothetes-config changes")
	}
}

func TestImageByDigest(t *testing.T) {
	cs := deployment(t, mustRender(t, valuesFiles()["full"]...)).Spec.Template.Spec.Containers
	if len(cs) == 0 {
		t.Fatal("the Deployment has no containers")
	}
	c := cs[0]
	want := "ghcr.io/nomothetes/nomothetes-operator@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if c.Image != want {
		t.Fatalf("image = %s, want %s", c.Image, want)
	}
}

func TestCRDsAreKept(t *testing.T) {
	objs := mustRender(t)
	for _, name := range []string{"managedpolicies.policy.nomothetes.io", "clustermanagedpolicies.policy.nomothetes.io"} {
		crd := mustFind(t, objs, "CustomResourceDefinition", name)
		for k, v := range chartgen.CRDAnnotations {
			if crd.GetAnnotations()[k] != v {
				t.Errorf("%s: annotation %s = %q, want %q", name, k, crd.GetAnnotations()[k], v)
			}
		}
	}
}

func TestInfoConfigMapHasNoData(t *testing.T) {
	cm := mustFind(t, mustRender(t), "ConfigMap", nomoinfo.Name)
	if _, ok := cm.Object["data"]; ok {
		t.Fatal("nomothetes-info must carry no data, or helm upgrade resets it")
	}
}

func rules(t *testing.T, o *unstructured.Unstructured) []rbacv1.PolicyRule {
	t.Helper()
	var r struct {
		Rules []rbacv1.PolicyRule `json:"rules"`
	}
	b, _ := yaml.Marshal(o.Object)
	if err := yaml.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return r.Rules
}

func roles(objs []*unstructured.Unstructured) []*unstructured.Unstructured {
	return append(ofKind(objs, "ClusterRole"), ofKind(objs, "Role")...)
}

// Design §3: never the Secrets API, exec, pods/proxy or wildcards.
func TestOperatorRBACIsNarrow(t *testing.T) {
	banned := []string{"secrets", "pods", "pods/exec", "pods/attach", "pods/proxy", "pods/portforward", "pods/ephemeralcontainers",
		"services/proxy", "nodes/proxy", "serviceaccounts/token", "*"}
	for name, args := range valuesFiles() {
		for _, o := range roles(mustRender(t, args...)) {
			if !strings.HasPrefix(o.GetName(), "nomothetes-operator") {
				continue
			}
			for _, r := range rules(t, o) {
				for _, res := range r.Resources {
					if slices.Contains(banned, res) {
						t.Errorf("%s: %s grants %s", name, o.GetName(), res)
					}
				}
				for _, v := range r.Verbs {
					if slices.Contains([]string{"*", "escalate", "bind", "impersonate", "patch"}, v) && !(v == "patch" && slices.ContainsFunc(r.Resources, func(s string) bool { return strings.HasSuffix(s, "/status") || s == "events" })) {
						t.Errorf("%s: %s grants verb %s on %v", name, o.GetName(), v, r.Resources)
					}
				}
				if slices.Contains(r.APIGroups, "*") {
					t.Errorf("%s: %s uses a wildcard API group", name, o.GetName())
				}
				if o.GetName() == "nomothetes-operator-cilium" && len(r.ResourceNames) == 0 {
					t.Errorf("%s: the Cilium namespace role must name every object", name)
				}
			}
		}
	}
}

func TestFamilyRolesAreOptIn(t *testing.T) {
	names := func(objs []*unstructured.Unstructured) []string {
		var out []string
		for _, o := range ofKind(objs, "ClusterRoleBinding") {
			if strings.HasPrefix(o.GetName(), "nomothetes-operator-") {
				out = append(out, o.GetName())
			}
		}
		slices.Sort(out)
		return out
	}
	if got := names(mustRender(t)); !slices.Equal(got, []string{"nomothetes-operator-ciliumnamespaced"}) {
		t.Fatalf("default family bindings = %v", got)
	}
	if got := names(mustRender(t, valuesFiles()["full"]...)); !slices.Equal(got, []string{"nomothetes-operator-ciliumclusterwide", "nomothetes-operator-ciliumnamespaced"}) {
		t.Fatalf("full family bindings = %v", got)
	}
}

func TestUserRoles(t *testing.T) {
	objs := mustRender(t, valuesFiles()["full"]...)
	for _, want := range []struct{ kind, name string }{
		{"ClusterRole", "nomothetes-view"}, {"Role", "nomothetes-view-info"}, {"Role", "nomothetes-telemetry"},
		{"ClusterRole", "nomothetes-edit"}, {"ClusterRole", "nomothetes-cluster-edit"}, {"ClusterRole", "nomothetes-protected-override"},
	} {
		o := mustFind(t, objs, want.kind, want.name)
		for k := range o.GetLabels() {
			if strings.HasPrefix(k, "rbac.authorization.k8s.io/aggregate-to-") {
				t.Errorf("%s must not be aggregated (%s)", want.name, k)
			}
		}
		for _, r := range rules(t, o) {
			for _, res := range r.Resources {
				if res == "secrets" || res == "pods" || res == "*" || (strings.HasSuffix(want.name, "edit") && strings.Contains(res, "/")) {
					t.Errorf("%s grants %s", want.name, res)
				}
			}
		}
	}
	tel := rules(t, mustFind(t, objs, "Role", "nomothetes-telemetry"))
	if len(tel) != 1 || !reflect.DeepEqual(tel[0].ResourceNames, []string{"nomothetes:http"}) || !slices.Equal(tel[0].Verbs, []string{"get"}) {
		t.Fatalf("telemetry rules = %+v", tel)
	}
	po := rules(t, mustFind(t, objs, "ClusterRole", "nomothetes-protected-override"))
	if len(po) != 1 || !slices.Equal(po[0].ResourceNames, []string{"kube-system"}) || !slices.Equal(po[0].Verbs, []string{"use"}) {
		t.Fatalf("protected-override rules = %+v", po)
	}
	po = rules(t, mustFind(t, mustRender(t), "ClusterRole", "nomothetes-protected-override"))
	if len(po) != 1 || len(po[0].ResourceNames) != 0 {
		t.Fatalf("default protected-override must not name namespaces: %+v", po)
	}
}

func cnpSpec(t *testing.T, objs []*unstructured.Unstructured) map[string]any {
	t.Helper()
	spec, _, _ := unstructured.NestedMap(mustFind(t, objs, "CiliumNetworkPolicy", "nomothetes-operator").Object, "spec")
	return spec
}

func TestOperatorNetworkPolicy(t *testing.T) {
	objs := mustRender(t)
	spec := cnpSpec(t, objs)
	// An empty or missing selector would select every endpoint.
	sel, found, err := unstructured.NestedStringMap(spec, "endpointSelector", "matchLabels")
	if err != nil || !found || len(sel) == 0 {
		t.Fatalf("CNP endpointSelector.matchLabels = %v (found %v, error %v): it must select the operator pod", sel, found, err)
	}
	podLabels := deployment(t, objs).Spec.Template.Labels
	for k, v := range sel {
		if podLabels[k] != v {
			t.Fatalf("CNP selector %s=%s does not match the operator pod labels %v", k, v, podLabels)
		}
	}
	ingress, _, _ := unstructured.NestedSlice(spec, "ingress")
	want := []string{`fromEntities:[kube-apiserver]` + "|8080", `fromEntities:[cluster]` + "|8082", `fromEntities:[host]` + "|8081"}
	var got []string
	for i, r := range ingress {
		m, _ := r.(map[string]any)
		ents, _, _ := unstructured.NestedStringSlice(m, "fromEntities")
		toPorts, _, _ := unstructured.NestedSlice(m, "toPorts")
		if len(toPorts) == 0 {
			t.Fatalf("ingress[%d] has no toPorts: %v", i, r)
		}
		tp, _ := toPorts[0].(map[string]any)
		ports, _ := tp["ports"].([]any)
		if len(ports) == 0 {
			t.Fatalf("ingress[%d].toPorts[0] has no ports: %v", i, r)
		}
		p, _ := ports[0].(map[string]any)
		port, _ := p["port"].(string)
		got = append(got, "fromEntities:["+strings.Join(ents, ",")+"]|"+port)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ingress = %v, want %v", got, want)
	}
	egress, _, _ := unstructured.NestedSlice(spec, "egress")
	if len(egress) != 3 {
		t.Fatalf("egress rules = %d, want 3 (apiserver, DNS, relay)", len(egress))
	}
}

func TestOperatorNetworkPolicyPodSources(t *testing.T) {
	spec := cnpSpec(t, mustRender(t, valuesFiles()["full"]...))
	peers := func(dir, field string) []map[string]any {
		var out []map[string]any
		rs, _, _ := unstructured.NestedSlice(spec, dir)
		for _, r := range rs {
			eps, _, _ := unstructured.NestedSlice(r.(map[string]any), field)
			for _, e := range eps {
				ml, _, _ := unstructured.NestedMap(e.(map[string]any), "matchLabels")
				out = append(out, ml)
			}
		}
		return out
	}
	want := []map[string]any{
		{"k8s:io.kubernetes.pod.namespace": "kube-system", "k8s-app": "konnectivity-agent"},
		{"k8s:io.kubernetes.pod.namespace": "monitoring", "app.kubernetes.io/name": "prometheus"},
	}
	if got := peers("ingress", "fromEndpoints"); !reflect.DeepEqual(got, want) {
		t.Fatalf("ingress pod sources = %v, want %v", got, want)
	}
	relay := map[string]any{"k8s:io.kubernetes.pod.namespace": "cilium", "k8s:k8s-app": "hubble-relay"}
	if got := peers("egress", "toEndpoints"); len(got) != 2 || !reflect.DeepEqual(got[1], relay) {
		t.Fatalf("egress peers = %v, want the relay in namespace cilium last", got)
	}
	b, _ := yaml.Marshal(spec)
	if !strings.Contains(string(b), `port: "4246"`) {
		t.Fatalf("relayPort 4246 not rendered:\n%s", b)
	}
}

// The operator compares the live CNP with this copy (queryApiExposure).
func TestNetworkPolicyCopyMatchesTheCNP(t *testing.T) {
	for name, args := range valuesFiles() {
		objs := mustRender(t, args...)
		cm := mustFind(t, objs, "ConfigMap", "nomothetes-config")
		data, found, _ := unstructured.NestedString(cm.Object, "data", nomoinfo.OperatorNetworkPolicyKey)
		cnp := find(objs, "CiliumNetworkPolicy", nomoinfo.OperatorNetworkPolicyName)
		if name == "minimal" {
			if found || cnp != nil {
				t.Errorf("minimal: networkPolicy.enabled=false must render neither the CNP nor its copy")
			}
			continue
		}
		var copySpec map[string]any
		if err := yaml.Unmarshal([]byte(data), &copySpec); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(copySpec, cnpSpec(t, objs)) {
			t.Errorf("%s: the copy in nomothetes-config differs from the CNP spec", name)
		}
	}
}
