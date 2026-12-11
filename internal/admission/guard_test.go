package admission

import (
	"context"
	"errors"
	"slices"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

func fakeReader(t *testing.T, objs ...client.Object) client.Reader {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).Build()
}

func liveObjects(t *testing.T, cfg *opconfig.Config, skipBinding string) []client.Object {
	var out []client.Object
	for _, e := range mustExpected(t, cfg) {
		out = append(out, e.Policy.DeepCopy())
		if e.Binding.Name != skipBinding {
			out = append(out, e.Binding.DeepCopy())
		}
	}
	return out
}

type failingReader struct{ client.Reader }

func (failingReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return errors.New("boom")
}

func TestGuardUnguardedReadsNothing(t *testing.T) {
	cfg := opconfig.Default()
	cfg.AdmissionPolicy.Required = false
	r, err := NewGuard(failingReader{}, cfg).Check(context.Background())
	if err != nil || r.State != nomoinfo.GuardUnguarded || r.Blocked() {
		t.Fatalf("Check = %+v, %v", r, err)
	}
}

// A nil configuration blocks every write, like the zero GuardResult: the
// operator cannot tell whether the guard is required or what to compare.
func TestGuardNilConfigIsMissing(t *testing.T) {
	r, err := NewGuard(failingReader{}, nil).Check(context.Background())
	if err != nil || r.State != nomoinfo.GuardMissing || !r.Blocked() {
		t.Fatalf("Check = %+v, %v", r, err)
	}
	if got := r.Info().Mismatches; !slices.Equal(got, []string{"guard: config: the operator has no configuration"}) {
		t.Fatalf("mismatches = %v", got)
	}
}

func TestGuardGuarded(t *testing.T) {
	cfg := opconfig.Default()
	r, err := NewGuard(fakeReader(t, liveObjects(t, cfg, "")...), cfg).Check(context.Background())
	if err != nil || r.State != nomoinfo.GuardGuarded || len(r.Mismatches) != 0 {
		t.Fatalf("Check = %+v, %v", r, err)
	}
}

func TestGuardMissingBinding(t *testing.T) {
	cfg := opconfig.Default()
	r, err := NewGuard(fakeReader(t, liveObjects(t, cfg, PolicyCRDGuard)...), cfg).Check(context.Background())
	if err != nil || !r.Blocked() {
		t.Fatalf("Check = %+v, %v", r, err)
	}
	info := r.Info()
	if info.State != nomoinfo.GuardMissing || !slices.Equal(info.Mismatches, []string{"nomothetes-crd-guard: binding: missing"}) {
		t.Fatalf("Info = %+v", info)
	}
}

func TestGuardWarnOnlyBinding(t *testing.T) {
	cfg := opconfig.Default()
	objs := liveObjects(t, cfg, "")
	for _, o := range objs {
		if b, ok := o.(*admissionregistrationv1.ValidatingAdmissionPolicyBinding); ok && b.Name == PolicyAuthorizer {
			b.Spec.ValidationActions = []admissionregistrationv1.ValidationAction{admissionregistrationv1.Warn}
		}
	}
	r, err := NewGuard(fakeReader(t, objs...), cfg).Check(context.Background())
	if err != nil || !r.Blocked() || len(r.Mismatches) != 1 || r.Mismatches[0].String() != "nomothetes-authorizer: binding.validationActions: Deny not present" {
		t.Fatalf("Check = %+v, %v", r, err)
	}
}

// A policy that is not found blocks like a missing binding.
func TestGuardMissingPolicy(t *testing.T) {
	cfg := opconfig.Default()
	var objs []client.Object
	for _, o := range liveObjects(t, cfg, "") {
		if p, ok := o.(*admissionregistrationv1.ValidatingAdmissionPolicy); ok && p.Name == PolicyChildrenGuard {
			continue
		}
		objs = append(objs, o)
	}
	r, err := NewGuard(fakeReader(t, objs...), cfg).Check(context.Background())
	if err != nil || !r.Blocked() {
		t.Fatalf("Check = %+v, %v", r, err)
	}
	if info := r.Info(); info.State != nomoinfo.GuardMissing || !slices.Equal(info.Mismatches, []string{"nomothetes-children-guard: policy: missing"}) {
		t.Fatalf("Info = %+v", info)
	}
}

func TestGuardReaderError(t *testing.T) {
	if _, err := NewGuard(failingReader{}, opconfig.Default()).Check(context.Background()); err == nil {
		t.Fatal("a read error must be returned")
	}
}

// bindingFailingReader fails every binding Get and reads policies from Reader.
type bindingFailingReader struct{ client.Reader }

func (r bindingFailingReader) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	if _, ok := obj.(*admissionregistrationv1.ValidatingAdmissionPolicyBinding); ok {
		return errors.New("boom")
	}
	return r.Reader.Get(ctx, key, obj, opts...)
}

// An error on a binding Get, after its policy was read, is returned too.
func TestGuardBindingReadError(t *testing.T) {
	cfg := opconfig.Default()
	r := bindingFailingReader{fakeReader(t, liveObjects(t, cfg, "")...)}
	if _, err := NewGuard(r, cfg).Check(context.Background()); err == nil {
		t.Fatal("a binding read error must be returned")
	}
}
