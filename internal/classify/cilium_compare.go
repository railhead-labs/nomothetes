package classify

import "slices"

// Fixed reason texts for Cilium rule comparison.
const (
	reasonRuleAdded       = "a rule entry (specs[]) is added, so new endpoints may be selected"
	reasonRuleRemoved     = "a rule entry (specs[]) is removed"
	reasonSelectorBroader = "the selector may match more endpoints"
	reasonSelectorNarrow  = "the selector may match fewer endpoints"
	reasonSelectorSwap    = "the selector is added or removed"
	reasonSideGained      = "a direction gains rules or turns default-deny on, so its endpoints flip to default-deny"
	reasonSideLost        = "a direction loses its rules or turns default-deny off"
	reasonAllowChanged    = "an existing allow rule is changed or removed"
	reasonRestrictive     = "an allow rule with fromRequires, toRequires or authentication is added, changed or removed; those fields restrict other rules of the same endpoints"
	reasonOtherChanged    = "a field other than rules, selectors, description and log changed"
	reasonWidenOnly       = "only non-L7 allow rules are appended to directions that already have rules"
)

// reasonSelectorDenyOrL7 is DenyOrL7's reason for a selector change on a rule
// that holds deny or L7 rules.
const reasonSelectorDenyOrL7 = "the selector of a rule that holds deny rules or L7 rules changed, so those rules move to other endpoints"

// compareRules labels an update of a Cilium resource. Rules are matched by
// position: spec first, then specs in order. Deny and L7 rules are compared
// per rule and direction, because moving one to another rule moves it to
// other endpoints. For the same reason a change to the endpointSelector or
// nodeSelector of a rule that holds deny or L7 rules, in the old or the new
// version, is DenyOrL7 too, whether the selector widens or narrows: it moves
// those rules to other endpoints, and a bypass approved for SelectorAdds must
// not also skip the DenyOrL7 consent.
func compareRules(b *builder, old, new []rule) {
	widen, appended := true, false
	for i := 0; i < max(len(old), len(new)); i++ {
		switch {
		case i >= len(old):
			b.add(SelectorAdds, reasonRuleAdded)
			if hasDenyOrL7(new[i : i+1]) {
				b.add(DenyOrL7, reasonDenyOrL7)
			}
			widen = false
		case i >= len(new):
			b.add(Narrowing, reasonRuleRemoved)
			if hasDenyOrL7(old[i : i+1]) {
				b.add(DenyOrL7, reasonDenyOrL7)
			}
			widen = false
		default:
			w, a := compareRule(b, old[i], new[i])
			widen = widen && w
			appended = appended || a
		}
	}
	if widen && appended && len(b.reasons) == 0 {
		b.add(WidenOnly, reasonWidenOnly)
	}
}

// compareRule labels one rule pair. It returns whether the pair is still
// widen-only and whether any allow rule was appended.
func compareRule(b *builder, o, n rule) (widen, appended bool) {
	widen = compareSelector(b, o.endpointSelector, n.endpointSelector)
	widen = compareSelector(b, o.nodeSelector, n.nodeSelector) && widen
	if !widen && hasDenyOrL7([]rule{o, n}) {
		// The selector changed and moves the rule's deny or L7 rules.
		b.add(DenyOrL7, reasonSelectorDenyOrL7)
	}
	for i := range sides {
		oHas := len(o.allow[i])+len(o.deny[i]) > 0
		nHas := len(n.allow[i])+len(n.deny[i]) > 0
		oDD := oHas && (o.defaultDeny[i] == nil || *o.defaultDeny[i])
		nDD := nHas && (n.defaultDeny[i] == nil || *n.defaultDeny[i])
		if (!oHas && nHas) || (!oDD && nDD) {
			b.add(SelectorAdds, reasonSideGained)
			widen = false
		}
		if (oHas && !nHas) || (oDD && !nDD) {
			b.add(Narrowing, reasonSideLost)
			widen = false
		}
		if !sameMultiset(o.deny[i], n.deny[i]) || !sameMultiset(o.allowL7[i], n.allowL7[i]) {
			b.add(DenyOrL7, reasonDenyOrL7)
			widen = false
		}
		if !sameMultiset(o.allowRestrict[i], n.allowRestrict[i]) {
			b.add(Narrowing, reasonRestrictive)
			widen = false
		}
		switch {
		case sameMultiset(o.allow[i], n.allow[i]):
		case subset(o.allow[i], n.allow[i]):
			appended = true
		default:
			b.add(Narrowing, reasonAllowChanged)
			widen = false
		}
	}
	if o.rest != n.rest {
		b.add(Narrowing, reasonOtherChanged)
		widen = false
	}
	return widen, appended
}

// compareSelector labels a selector change and reports whether it is unchanged.
// More requirements can only match fewer endpoints, fewer can only match more.
func compareSelector(b *builder, o, n *selectorReqs) bool {
	switch {
	case o == nil && n == nil:
		return true
	case o == nil || n == nil:
		b.add(SelectorAdds, reasonSelectorSwap)
		b.add(Narrowing, reasonSelectorSwap)
		return false
	}
	if slices.Equal(o.reqs, n.reqs) {
		return true
	}
	oInN, nInO := subset(o.reqs, n.reqs), subset(n.reqs, o.reqs)
	if !oInN {
		b.add(SelectorAdds, reasonSelectorBroader)
	}
	if !nInO {
		b.add(Narrowing, reasonSelectorNarrow)
	}
	return false
}

// sameMultiset reports whether a and b hold the same strings with the same counts.
func sameMultiset(a, b []string) bool {
	return len(a) == len(b) && subset(a, b)
}

// subset reports whether every element of a appears in b at least as often.
func subset(a, b []string) bool {
	counts := map[string]int{}
	for _, s := range b {
		counts[s]++
	}
	for _, s := range a {
		if counts[s] == 0 {
			return false
		}
		counts[s]--
	}
	return true
}
