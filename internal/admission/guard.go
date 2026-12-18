package admission

import (
	"context"
	"fmt"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

type liveGuard struct {
	r        client.Reader
	required bool
	want     []Expected
	err      error
}

// noConfig is the mismatch a guard without a configuration reports.
var noConfig = Mismatch{Policy: "guard", Field: "config", Detail: "the operator has no configuration"}

// NewGuard returns a Guard that reads the live objects through r. With
// cfg.AdmissionPolicy.Required false it always returns GuardUnguarded and
// reads nothing. A nil cfg fails closed: every check returns GuardMissing
// (noConfig) and reads nothing, because nothing says whether the guard is
// required or what to compare. r needs get on validatingadmissionpolicies and
// validatingadmissionpolicybindings (list and watch too when r is a cache).
func NewGuard(r client.Reader, cfg *opconfig.Config) Guard {
	if cfg == nil {
		return GuardFunc(func(context.Context) (GuardResult, error) {
			return GuardResult{State: nomoinfo.GuardMissing, Mismatches: []Mismatch{noConfig}}, nil
		})
	}
	g := &liveGuard{r: r, required: cfg.AdmissionPolicy.Required}
	if g.required {
		g.want, g.err = ExpectedObjects(cfg)
	}
	return g
}

func (g *liveGuard) Check(ctx context.Context) (GuardResult, error) {
	if !g.required {
		return GuardResult{State: nomoinfo.GuardUnguarded}, nil
	}
	if g.err != nil {
		return GuardResult{}, g.err
	}
	var all []Mismatch
	for _, w := range g.want {
		p := &admissionregistrationv1.ValidatingAdmissionPolicy{}
		if err := g.r.Get(ctx, client.ObjectKey{Name: w.Policy.Name}, p); apierrors.IsNotFound(err) {
			p = nil
		} else if err != nil {
			return GuardResult{}, fmt.Errorf("admission guard: get policy %s: %w", w.Policy.Name, err)
		}
		b := &admissionregistrationv1.ValidatingAdmissionPolicyBinding{}
		if err := g.r.Get(ctx, client.ObjectKey{Name: w.Binding.Name}, b); apierrors.IsNotFound(err) {
			b = nil
		} else if err != nil {
			return GuardResult{}, fmt.Errorf("admission guard: get binding %s: %w", w.Binding.Name, err)
		}
		all = append(all, Compare(w, p, b)...)
	}
	if len(all) > 0 {
		return GuardResult{State: nomoinfo.GuardMissing, Mismatches: all}, nil
	}
	return GuardResult{State: nomoinfo.GuardGuarded}, nil
}

// Info converts r to the nomothetes-info form.
func (r GuardResult) Info() nomoinfo.Guard {
	g := nomoinfo.Guard{State: r.State}
	for _, m := range r.Mismatches {
		g.Mismatches = append(g.Mismatches, m.String())
	}
	return g
}
