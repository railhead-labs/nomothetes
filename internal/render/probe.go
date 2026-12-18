package render

import (
	"errors"
	"fmt"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
)

// The probe's unsatisfiable selector: ProbeSelectorKey In [ProbeSelectorValue]
// and ProbeSelectorKey DoesNotExist. No label set meets both (verified in
// Cilium 1.18.17, 1.19.11 and 1.20.5). The key has no source prefix, so it
// would match a label of any source; the M0.09 kind test labels a pod with it
// and proves the probe does not select the pod.
const (
	ProbeSelectorKey   = "policy.nomothetes.io/probe"
	ProbeSelectorValue = "x"
)

// Probe returns the throw-away probe for a rendered Cilium primary: named
// ProbeName(base), same rules, every endpointSelector and nodeSelector
// replaced by an unsatisfiable selector (In [x] plus DoesNotExist on one key).
//
// DESIGN DEVIATION (M0.02): the selector is not replaced. Its own
// requirements stay and the two unsatisfiable requirements are appended to
// matchExpressions, so Cilium still validates the subject selector the update
// writes. ANDing anything with the pair still matches nothing. A nodeSelector
// stays a nodeSelector, so Cilium's host-policy checks still apply.
//
// The probe keeps the primary's labels and ownerReferences, so the
// children-guard VAP admits it as an operator-owned child. A rule without a
// selector is InvalidSpec: it could not be made to select nothing. Error
// paths are MP paths ("spec.resource..."), because the probe is always made
// from the primary.
func Probe(primary *Child) (*Child, error) {
	if primary == nil || primary.Object == nil {
		return nil, errors.New("render: Probe needs a rendered primary")
	}
	if primary.Role != v1alpha1.RolePrimary {
		return nil, fmt.Errorf("render: Probe needs a Primary child, not %q", primary.Role)
	}
	k, ok := kinds.Lookup(primary.Object.GetAPIVersion(), primary.Object.GetKind())
	if !ok || (k.Family != kinds.FamilyCiliumNamespaced && k.Family != kinds.FamilyCiliumClusterwide) {
		return nil, errors.New("render: only Cilium policies have probes")
	}
	const base = "spec.resource"
	obj := primary.Object.DeepCopy()
	obj.SetName(ProbeName(primary.Object.GetName()))
	rules, err := rulesOf(obj.Object, base)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		found := false
		for _, f := range []string{fieldEndpointSelector, fieldNodeSelector} {
			p := join(base, r.path+"."+f)
			sel, ok, err := optMap(r.m, f, p)
			if err != nil {
				return nil, err
			}
			if ok {
				found = true
				if err := makeUnsatisfiable(sel, p); err != nil {
					return nil, err
				}
			}
		}
		if !found {
			return nil, invalid(join(base, r.path), "needs an endpointSelector or a nodeSelector, or the probe could select endpoints")
		}
	}
	h, err := ContentHash(obj)
	if err != nil {
		return nil, fmt.Errorf("render: hash: %w", err)
	}
	return &Child{Role: v1alpha1.RoleProbe, Object: obj, RenderedHash: h}, nil
}

// makeUnsatisfiable appends the probe requirements to sel.matchExpressions.
func makeUnsatisfiable(sel map[string]any, path string) error {
	var exprs []any
	if v, ok := sel["matchExpressions"]; ok && v != nil {
		list, isList := v.([]any)
		if !isList {
			return invalid(path+".matchExpressions", "must be a list")
		}
		exprs = list
	}
	sel["matchExpressions"] = append(exprs,
		map[string]any{"key": ProbeSelectorKey, "operator": "In", "values": []any{ProbeSelectorValue}},
		map[string]any{"key": ProbeSelectorKey, "operator": "DoesNotExist"},
	)
	return nil
}
