package chart

import (
	"reflect"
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

func TestFullConfig(t *testing.T) {
	cfg := renderedConfig(t, mustRender(t, valuesFiles()["full"]...))
	if !cfg.Kinds.CiliumClusterwide || cfg.Cilium.Namespace != "cilium" ||
		cfg.AdmissionPolicy.BreakGlassGroups[0] != "platform-breakglass" || len(cfg.ProtectedNamespaces) != 3 {
		t.Fatalf("full values render %+v", cfg)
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
