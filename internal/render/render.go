package render

import (
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
)

// familyRules are the rendering steps of one kind family.
type familyRules struct {
	// check refuses content the family cannot render (InvalidSpec).
	check func(in *input, opts Options) error
	// candidate turns in.obj into the candidate's content and reports what it changed.
	candidate func(in *input, owner Owner, firstPolicy bool) ([]Change, error)
}

// families maps each served kind family to its rules. A Cilium primary is
// rendered as written and named after the owner, so there is no primary or
// naming step. Gateway routes (M3) and Tetragon (M4) add their families here,
// with the fields they need: a primary step (Tetragon's policy-mode), their
// own child names (Tetragon's nmt-...-p<rev>), and no candidate step for
// routes. Until then kinds.Kind.Served is false for them and decode refuses
// them before this table is read.
var families = map[kinds.Family]familyRules{
	kinds.FamilyCiliumNamespaced:  {check: checkCilium, candidate: shadowCilium},
	kinds.FamilyCiliumClusterwide: {check: checkCilium, candidate: shadowCilium},
}

// Render renders spec for owner. It returns *InvalidSpecError for every refusal
// listed in design §3 ("Rendering rejects with InvalidSpec") and for:
//   - an embedded metadata.namespace that is set and differs from owner.Namespace
//     (a CMP's embedded objects must have none);
//   - an owner whose OwnerValue does not fit in a label value (63 characters).
//
// Every child gets the labels v1alpha1.LabelManagedBy=LabelManagedByValue and
// v1alpha1.LabelOwner=owner.LabelValue(), owner.OwnerReference() when non-nil,
// and namespace owner.Namespace. From embedded metadata only the name and the
// labels are copied, minus LabelManagedBy and any label whose key prefix is
// nomothetes.io or ends in ".nomothetes.io". Embedded finalizers or
// ownerReferences are InvalidSpec. The primary keeps the base name; the candidate is named
// CandidateName(base, RenderedHash). The base name is the embedded
// metadata.name, or owner.Name when it is empty.
//
// M0.02 adds these refusals (InvalidSpec): a Cilium policy with no rule
// (neither spec nor a specs entry); a rule without endpointSelector or
// nodeSelector, or whose selector's matchExpressions is not a list of
// objects; a rule whose ingress, ingressDeny, egress and egressDeny lists are
// all empty or absent (every Cilium agent rejects it); nodeSelector in any
// CiliumNetworkPolicy; nodeSelector in a candidate CCNP; a spec.log.value that
// starts with "nmt:"; more than one L7 type in one toPorts entry; Kafka,
// l7proto or l7 rules when opts.CiliumMinor is 0 or at least 20; on earlier
// minors, an l7 list without l7proto, or a non-empty one beside an empty
// l7proto (Cilium rejects both); a kind that is not served or belongs to the
// other owner kind; an embedded generateName, or a name other than
// owner.Name. Render never changes spec. Children carry no null map entry:
// the API server would prune it (dropNulls).
func Render(owner Owner, spec *v1alpha1.ManagedPolicySpec, opts Options) (*Result, error) {
	r, _, err := render(owner, spec, opts)
	return r, err
}

// CandidateChanges renders spec like Render and returns what rendering changed
// in the candidate, in rule order. It returns nil when spec has no candidate.
// check, plan and evidence use it to say which deny and L7 parts the candidate
// does not evaluate.
func CandidateChanges(owner Owner, spec *v1alpha1.ManagedPolicySpec, opts Options) ([]Change, error) {
	_, changes, err := render(owner, spec, opts)
	return changes, err
}

func render(owner Owner, spec *v1alpha1.ManagedPolicySpec, opts Options) (*Result, []Change, error) {
	if spec == nil {
		return nil, nil, errors.New("render: spec is nil")
	}
	if err := checkOwner(owner); err != nil {
		return nil, nil, err
	}
	resObj, err := spec.ResourceObject()
	if err != nil {
		return nil, nil, invalid("spec.resource", "is not a valid object with apiVersion and kind")
	}
	candObj, err := spec.CandidateObject()
	if err != nil {
		return nil, nil, invalid("spec.candidate", "is not a valid object with apiVersion and kind")
	}
	if resObj == nil && candObj == nil {
		return nil, nil, invalid("spec", "spec.resource or spec.candidate must be set")
	}
	res, err := decode(owner, resObj, "spec.resource", v1alpha1.RolePrimary, opts)
	if err != nil {
		return nil, nil, err
	}
	cand, err := decode(owner, candObj, "spec.candidate", v1alpha1.RoleCandidate, opts)
	if err != nil {
		return nil, nil, err
	}

	out := &Result{Owner: owner}
	if res != nil {
		if out.Primary, err = assemble(res); err != nil {
			return nil, nil, err
		}
	}
	var changes []Change
	if cand != nil {
		changes, err = families[cand.kind.Family].candidate(cand, owner, res == nil)
		if err != nil {
			return nil, nil, err
		}
		if out.Candidate, err = assemble(cand); err != nil {
			return nil, nil, err
		}
		name, err := CandidateName(owner.Name, out.Candidate.RenderedHash)
		if err != nil {
			return nil, nil, err
		}
		out.Candidate.Object.SetName(name)
	}
	return out, changes, nil
}

// decode checks one embedded object and returns it with its context, or nil
// when it is absent.
func decode(owner Owner, u *unstructured.Unstructured, base string, role v1alpha1.ChildRole, opts Options) (*input, error) {
	if u == nil {
		return nil, nil
	}
	k, ok := kinds.Lookup(u.GetAPIVersion(), u.GetKind())
	switch {
	case !ok:
		return nil, invalid(base+".kind", "apiVersion and kind are not an in-scope policy kind")
	case !k.Served:
		return nil, invalid(base+".kind", "this kind is not served until milestone "+k.Milestone)
	case k.Namespaced && owner.Kind != v1alpha1.KindManagedPolicy:
		return nil, invalid(base+".kind", "namespaced kinds belong in a ManagedPolicy")
	case !k.Namespaced && owner.Kind != v1alpha1.KindClusterManagedPolicy:
		return nil, invalid(base+".kind", "cluster-scoped kinds belong in a ClusterManagedPolicy")
	}
	fam, ok := families[k.Family]
	if !ok {
		return nil, fmt.Errorf("render: no renderer for kind family %s", k.Family)
	}
	meta, err := childMeta(owner, u.Object, base)
	if err != nil {
		return nil, err
	}
	in := &input{kind: k, obj: u.Object, base: base, role: role, meta: meta}
	if err := fam.check(in, opts); err != nil {
		return nil, err
	}
	return in, nil
}

// assemble builds a child from in: apiVersion, kind, the child metadata, and
// spec and specs. Every other top-level field (status) is dropped, and so is
// every null map entry the API server would prune (dropNulls), before the
// hash. Primaries and candidates pass through here; a probe is a copy of a
// primary.
func assemble(in *input) (*Child, error) {
	obj := map[string]any{
		"apiVersion": in.obj["apiVersion"],
		"kind":       in.obj["kind"],
		"metadata":   in.meta,
	}
	for _, f := range []string{fieldSpec, fieldSpecs} {
		if v, ok := in.obj[f]; ok && v != nil {
			obj[f] = v
		}
	}
	dropNulls(obj)
	u := &unstructured.Unstructured{Object: obj}
	h, err := ContentHash(u)
	if err != nil {
		return nil, fmt.Errorf("render: hash: %w", err)
	}
	return &Child{Role: in.role, Object: u, RenderedHash: h}, nil
}
