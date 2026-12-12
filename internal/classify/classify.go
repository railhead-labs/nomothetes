package classify

import (
	"errors"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/render"
)

// Fixed reason texts. They are computed by nomo, never copied from input.
const (
	reasonUnparseable   = "spec.resource could not be parsed, so the change cannot be classified"
	reasonUnknownKind   = "the resource kind is not one Nomothetes can classify"
	reasonKindChanged   = "the resource apiVersion or kind changed"
	reasonRemoved       = "spec.resource is removed"
	reasonRevert        = "spec.resource equals an earlier resource on the base branch"
	reasonFirst         = "there is no earlier spec.resource"
	reasonRoute         = "Gateway route change: static checks plus controller status"
	reasonTetragon      = "change to a Tetragon policy with enforcement actions"
	reasonDenyOrL7First = "the first resource holds deny rules or L7 rules"
	reasonDenyOrL7      = "deny rules or L7 rules are added, changed or removed"
)

// reasonDenyOrL7Unparseable is DenyOrL7's reason when a first or kind-changed
// resource cannot be parsed: it is labelled DenyOrL7 to be safe.
const reasonDenyOrL7Unparseable = "the resource could not be parsed, so it is treated as holding deny rules or L7 rules"

// tetragonEnforceActions are Tetragon's enforcement actions (design §3).
var tetragonEnforceActions = []string{"sigkill", "signal", "notifyenforcer", "override", "set"}

// Classify labels one change. It never fails on content it cannot parse:
// such input is labelled Narrowing. It returns an error only for an Input
// with both Old and New nil.
//
// Only spec.resource is classified: it is what enforces. A candidate has no
// enforcing effect beyond the side effects `check` reports (design principle 5).
// A change that leaves spec.resource unchanged gets no labels.
func Classify(in Input) (Result, error) {
	if in.Old == nil && in.New == nil {
		return Result{}, errors.New("classify: Old and New are both nil")
	}
	b := newBuilder()
	oldRes, oldErr := resourceOf(in.Old)
	newRes, newErr := resourceOf(in.New)
	if oldErr != nil || newErr != nil {
		b.add(Narrowing, reasonUnparseable)
		return b.result(), nil
	}
	switch {
	case oldRes == nil && newRes == nil:
		// Candidate-only on both sides: nothing enforcing changes.
	case newRes == nil:
		b.add(Removal, reasonRemoved)
	default:
		newHash, err := render.EmbeddedHash(newRes)
		if err != nil {
			b.add(Narrowing, reasonUnparseable)
			break
		}
		if oldRes != nil {
			oldHash, err := render.EmbeddedHash(oldRes)
			if err != nil {
				b.add(Narrowing, reasonUnparseable)
				break
			}
			if oldHash == newHash {
				break // resource unchanged
			}
		}
		if slices.Contains(in.EarlierResourceHashes, newHash) {
			b.add(Revert, reasonRevert)
			break
		}
		classifyResource(b, oldRes, newRes)
	}
	return b.result(), nil
}

// resourceOf decodes spec.resource. A nil spec or an absent resource gives nil, nil.
func resourceOf(s *v1alpha1.ManagedPolicySpec) (*unstructured.Unstructured, error) {
	if s == nil {
		return nil, nil
	}
	u, err := s.ResourceObject()
	if err != nil {
		return nil, err
	}
	if u != nil && (u.GetAPIVersion() == "" || u.GetKind() == "") {
		return nil, errors.New("embedded object without apiVersion or kind")
	}
	return u, nil
}

func classifyResource(b *builder, oldRes, newRes *unstructured.Unstructured) {
	k, ok := kinds.Lookup(newRes.GetAPIVersion(), newRes.GetKind())
	if !ok {
		b.add(Narrowing, reasonUnknownKind)
		return
	}
	cilium := k.Family == kinds.FamilyCiliumNamespaced || k.Family == kinds.FamilyCiliumClusterwide
	if oldRes != nil && (oldRes.GetAPIVersion() != newRes.GetAPIVersion() || oldRes.GetKind() != newRes.GetKind()) {
		b.add(FirstPolicy, reasonKindChanged)
		b.add(Narrowing, reasonKindChanged)
		if cilium {
			if rules, err := parseRules(newRes); err != nil {
				b.add(DenyOrL7, reasonDenyOrL7Unparseable)
			} else if hasDenyOrL7(rules) {
				b.add(DenyOrL7, reasonDenyOrL7First)
			}
		}
		return
	}
	switch k.Family {
	case kinds.FamilyGatewayRoutes:
		b.add(Route, reasonRoute)
		return
	case kinds.FamilyTetragonNamespaced, kinds.FamilyTetragonClusterwide:
		// M4 refines this. Observe-only Tetragon policies enforce nothing.
		if enforcing(newRes.Object["spec"]) || (oldRes != nil && enforcing(oldRes.Object["spec"])) {
			b.add(TetragonEnforce, reasonTetragon)
		}
		return
	}
	newRules, err := parseRules(newRes)
	if oldRes == nil {
		// A first policy keeps its measured labels even when the parser cannot
		// read it, as in the kind-change branch: Narrowing alone is consentable.
		b.add(FirstPolicy, reasonFirst)
		if err != nil {
			b.add(DenyOrL7, reasonDenyOrL7Unparseable)
		} else if hasDenyOrL7(newRules) {
			b.add(DenyOrL7, reasonDenyOrL7First)
		}
	}
	if err != nil {
		b.add(Narrowing, reasonUnparseable)
		return
	}
	if oldRes == nil {
		return
	}
	oldRules, err := parseRules(oldRes)
	if err != nil {
		b.add(Narrowing, reasonUnparseable)
		return
	}
	compareRules(b, oldRules, newRules)
}

// enforcing reports whether a Tetragon spec holds a matchActions entry with an
// enforcement action anywhere.
func enforcing(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		if acts, ok := t["matchActions"].([]any); ok {
			for _, a := range acts {
				if m, ok := a.(map[string]any); ok {
					if s, ok := m["action"].(string); ok && slices.Contains(tetragonEnforceActions, strings.ToLower(s)) {
						return true
					}
				}
			}
		}
		for _, e := range t {
			if enforcing(e) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if enforcing(e) {
				return true
			}
		}
	}
	return false
}

// builder collects labels and the first reason given for each.
type builder struct {
	reasons map[Label]string
}

func newBuilder() *builder { return &builder{reasons: map[Label]string{}} }

func (b *builder) add(l Label, reason string) {
	if _, ok := b.reasons[l]; !ok {
		b.reasons[l] = reason
	}
}

func (b *builder) result() Result {
	labels := make([]Label, 0, len(b.reasons))
	for l := range b.reasons {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	return Result{Labels: labels, Reasons: b.reasons}
}
