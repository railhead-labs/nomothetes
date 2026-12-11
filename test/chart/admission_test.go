package chart

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// renderedConfig parses config.yaml from the rendered nomothetes-config.
func renderedConfig(t *testing.T, objs []*unstructured.Unstructured) *opconfig.Config {
	t.Helper()
	cm := mustFind(t, objs, "ConfigMap", opconfig.ConfigMapName)
	data, _, _ := unstructured.NestedString(cm.Object, "data", opconfig.ConfigMapKey)
	cfg, err := opconfig.Parse([]byte(data))
	if err != nil {
		t.Fatalf("rendered config.yaml does not parse: %v\n%s", err, data)
	}
	return cfg
}

func TestDefaultConfigIsTheOperatorDefault(t *testing.T) {
	if got := renderedConfig(t, mustRender(t)); !reflect.DeepEqual(got, opconfig.Default()) {
		t.Fatalf("default values render %+v, want opconfig.Default() %+v", got, opconfig.Default())
	}
}

// first returns ss[0], or "" for an empty list, so that a missing value
// fails the comparison instead of panicking.
func first(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	return ss[0]
}

func TestFullConfig(t *testing.T) {
	cfg := renderedConfig(t, mustRender(t, valuesFiles()["full"]...))
	if !cfg.Kinds.CiliumClusterwide || cfg.Cilium.Namespace != "cilium" ||
		first(cfg.AdmissionPolicy.BreakGlassGroups) != "platform-breakglass" || len(cfg.ProtectedNamespaces) != 3 {
		t.Fatalf("full values render %+v", cfg)
	}
}

// opconfig parses config.yaml as YAML 1.1, where names the schema accepts,
// such as on, null, 1234, 0x1f or 1e3, read as a bool, null or number unless
// they are quoted. Each parses back as the same string, and the Role and
// RoleBinding in the Cilium namespace keep it as their namespace.
func TestConfigNamesStayStrings(t *testing.T) {
	for _, s := range []string{"on", "yes", "null", "1234", "0x1f", "1e3"} {
		objs := mustRender(t,
			"--set-string", "cilium.namespace="+s,
			"--set-string", "protectedNamespaces[0]="+s,
			"--set-string", "admissionPolicy.gitopsAppliers[0]="+s,
			"--set-string", "admissionPolicy.systemDeleters[0]="+s,
			"--set-string", "admissionPolicy.breakGlassGroups[0]="+s,
		)
		cfg := renderedConfig(t, objs)
		ap := cfg.AdmissionPolicy
		if cfg.Cilium.Namespace != s || first(cfg.ProtectedNamespaces) != s ||
			first(ap.GitOpsAppliers) != s || first(ap.SystemDeleters) != s || first(ap.BreakGlassGroups) != s {
			t.Errorf("%s: config.yaml parses as %+v", s, cfg)
		}
		for _, kind := range []string{"Role", "RoleBinding"} {
			if got := mustFind(t, objs, kind, "nomothetes-operator-cilium").GetNamespace(); got != s {
				t.Errorf("%s: %s nomothetes-operator-cilium has namespace %q", s, kind, got)
			}
		}
	}
}

// config.yaml quotes the release namespace, so a name YAML 1.1 would retype
// (on, or digits only) reaches the operator as the same string. The chart
// refuses every release namespace but nomothetes-system, so this renders a
// copy of the chart without that guard.
func TestConfigReleaseNamespaceStaysAString(t *testing.T) {
	requireHelm(t)
	dir := filepath.Join(t.TempDir(), "nomothetes")
	if err := os.CopyFS(dir, os.DirFS(chartDir)); err != nil {
		t.Fatal(err)
	}
	helpers := filepath.Join(dir, "templates", "_helpers.tpl")
	data, err := os.ReadFile(helpers)
	if err != nil {
		t.Fatal(err)
	}
	const guard = `{{- fail "install the nomothetes chart in namespace nomothetes-system (helm install -n nomothetes-system)" -}}`
	if strings.Count(string(data), guard) != 1 {
		t.Fatalf("%s no longer holds the namespace guard this test removes", helpers)
	}
	if err := os.WriteFile(helpers, []byte(strings.Replace(string(data), guard, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"on", "1234"} {
		out, err := helm(t, "template", "nomothetes", dir, "--namespace", ns)
		if err != nil {
			t.Fatalf("helm template --namespace %s: %v", ns, err)
		}
		if got := renderedConfig(t, decode(t, out)).Namespace; got != ns {
			t.Errorf("release namespace %s: config.yaml namespace parses as %q", ns, got)
		}
	}
}

// The chart renders exactly the VAPs the operator's guard expects for the
// configuration the chart renders. This is what keeps them from drifting.
func TestRenderedVAPsMatchTheOperator(t *testing.T) {
	for name, args := range valuesFiles() {
		objs := mustRender(t, args...)
		cfg := renderedConfig(t, objs)
		policies := ofKind(objs, "ValidatingAdmissionPolicy")
		bindings := ofKind(objs, "ValidatingAdmissionPolicyBinding")
		if !cfg.AdmissionPolicy.Enabled {
			if len(policies)+len(bindings) != 0 {
				t.Errorf("%s: admissionPolicy.enabled=false still renders VAPs", name)
			}
			continue
		}
		want, err := admission.ExpectedObjects(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if len(policies) != len(want) || len(bindings) != len(want) {
			t.Fatalf("%s: rendered %d policies and %d bindings, want %d each", name, len(policies), len(bindings), len(want))
		}
		for _, w := range want {
			p := &admissionregistrationv1.ValidatingAdmissionPolicy{}
			b := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
			fromU(t, mustFind(t, objs, "ValidatingAdmissionPolicy", w.Policy.Name), p)
			fromU(t, mustFind(t, objs, "ValidatingAdmissionPolicyBinding", w.Binding.Name), b)
			if ms := admission.Compare(w, p, b); len(ms) != 0 {
				t.Errorf("%s: %s differs from the operator's expectation: %v", name, w.Policy.Name, ms)
			}
		}
	}
}

func fromU(t *testing.T, u *unstructured.Unstructured, into any) {
	t.Helper()
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(u.Object, into, true); err != nil {
		t.Fatalf("%s %s: %v", u.GetKind(), u.GetName(), err)
	}
}
