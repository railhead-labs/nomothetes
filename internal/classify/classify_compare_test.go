package classify

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

func TestDescriptionAndLogAreIgnored(t *testing.T) {
	described := base + "description: reviewed in PR 7\nlog: {value: audit}\n"
	expect(t, "description and log only", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, described), nil)}))
}

func TestWidenOnly(t *testing.T) {
	appended := base + `- fromEndpoints: [{matchLabels: {app: batch}}]
  toPorts: [{ports: [{port: "9090", protocol: TCP}]}]
`
	expect(t, "allow appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, appended), nil)}), WidenOnly)
	l7Appended := base + `- fromEndpoints: [{matchLabels: {app: batch}}]
  toPorts: [{ports: [{port: "9090", protocol: TCP}], rules: {http: [{method: GET}]}}]
`
	expect(t, "L7 allow appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, l7Appended), nil)}), DenyOrL7)
	newSide := base + "egress: [{toEndpoints: [{matchLabels: {app: db}}]}]\n"
	expect(t, "allow into a new direction", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, newSide), nil)}), SelectorAdds)
	// fromRequires limits every rule of the endpoint (Cilium 1.18 still accepts it),
	// and an authentication requirement wins over other allows on the same traffic.
	requires := base + `- fromEndpoints: [{matchLabels: {app: batch}}]
  fromRequires: [{matchLabels: {env: prod}}]
`
	expect(t, "allow with fromRequires appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, requires), nil)}), Narrowing)
	auth := base + `- fromEndpoints: [{matchLabels: {app: web}}]
  authentication: {mode: required}
`
	expect(t, "allow with authentication appended", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, auth), nil)}), Narrowing)
}

func TestNarrowing(t *testing.T) {
	changed := strings.Replace(base, `"8080"`, `"8081"`, 1)
	expect(t, "allow changed", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, changed), nil)}), Narrowing)
	removedSide := "endpointSelector: {matchLabels: {app: api}}\negress: [{toEndpoints: [{}]}]\n"
	withEgress := base + "egress: [{toEndpoints: [{}]}]\n"
	expect(t, "direction removed", labels(t, Input{Old: spec(cnp(t, withEgress), nil), New: spec(cnp(t, removedSide), nil)}), Narrowing)
	off := base + "enableDefaultDeny: {ingress: false}\n"
	expect(t, "default-deny turned off", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, off), nil)}), Narrowing)
	expect(t, "default-deny turned on", labels(t, Input{Old: spec(cnp(t, off), nil), New: spec(cnp(t, base), nil)}), SelectorAdds)
	labelled := base + "labels: [{key: team, value: a}]\n"
	expect(t, "other field", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, labelled), nil)}), Narrowing)
}

func TestSelectorChanges(t *testing.T) {
	narrower := strings.Replace(base, "matchLabels: {app: api}", "matchLabels: {app: api, tier: web}", 1)
	broader := strings.Replace(base, "matchLabels: {app: api}", "matchLabels: {}", 1)
	swapped := strings.Replace(base, "matchLabels: {app: api}", "matchLabels: {app: other}", 1)
	sameAsExpr := strings.Replace(base, "matchLabels: {app: api}", "matchExpressions: [{key: app, operator: In, values: [api]}]", 1)
	old := spec(cnp(t, base), nil)
	expect(t, "narrower", labels(t, Input{Old: old, New: spec(cnp(t, narrower), nil)}), Narrowing)
	expect(t, "broader", labels(t, Input{Old: old, New: spec(cnp(t, broader), nil)}), SelectorAdds)
	expect(t, "swapped", labels(t, Input{Old: old, New: spec(cnp(t, swapped), nil)}), Narrowing, SelectorAdds)
	expect(t, "same selector, other form", labels(t, Input{Old: old, New: spec(cnp(t, sameAsExpr), nil)}))
}

func TestDenyChangesAndSpecs(t *testing.T) {
	deny := base + "ingressDeny: [{fromEntities: [world]}]\n"
	expect(t, "deny added", labels(t, Input{Old: spec(cnp(t, base), nil), New: spec(cnp(t, deny), nil)}), DenyOrL7)
	expect(t, "deny removed", labels(t, Input{Old: spec(cnp(t, deny), nil), New: spec(cnp(t, base), nil)}), DenyOrL7)

	withSpecs := func(n int) *runtime.RawExtension {
		var b strings.Builder
		b.WriteString(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},"specs":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(`{"endpointSelector":{"matchLabels":{"n":"` + string(rune('a'+i)) + `"}},"ingress":[{}]}`)
		}
		b.WriteString("]}")
		return raw(b.String())
	}
	expect(t, "specs entry added", labels(t, Input{Old: spec(withSpecs(1), nil), New: spec(withSpecs(2), nil)}), SelectorAdds)
	expect(t, "specs entry removed", labels(t, Input{Old: spec(withSpecs(2), nil), New: spec(withSpecs(1), nil)}), Narrowing)

	// Moving a deny rule to another specs entry moves it to other endpoints.
	denyAt := func(n int) *runtime.RawExtension {
		rules := []string{
			`{"endpointSelector":{"matchLabels":{"n":"a"}},"ingress":[{}]}`,
			`{"endpointSelector":{"matchLabels":{"n":"b"}},"ingress":[{}]}`,
		}
		rules[n] = strings.Replace(rules[n], `"ingress":[{}]`, `"ingress":[{}],"ingressDeny":[{"fromEntities":["world"]}]`, 1)
		return raw(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},"specs":[` + strings.Join(rules, ",") + `]}`)
	}
	expect(t, "deny moved to another specs entry", labels(t, Input{Old: spec(denyAt(0), nil), New: spec(denyAt(1), nil)}), DenyOrL7)
}

// TestSelectorChangeMovesDenyOrL7: a selector change moves the rule's deny and
// L7 rules to other endpoints, as moving them to another specs entry does, so
// it is DenyOrL7 whether the selector widens or narrows. A bypass approved for
// SelectorAdds must not also skip the DenyOrL7 consent.
func TestSelectorChangeMovesDenyOrL7(t *testing.T) {
	sel := "matchLabels: {app: api}"
	deny := base + "ingressDeny: [{fromEntities: [world]}]\n"
	widened := strings.Replace(deny, sel, "matchLabels: {}", 1)
	in := Input{Old: spec(cnp(t, deny), nil), New: spec(cnp(t, widened), nil)}
	expect(t, "endpointSelector widened on a rule with ingressDeny", labels(t, in), DenyOrL7, SelectorAdds)
	r, err := Classify(in)
	if err != nil {
		t.Fatal(err)
	}
	if r.Reasons[DenyOrL7] != reasonSelectorDenyOrL7 {
		t.Errorf("DenyOrL7 reason = %q, want %q", r.Reasons[DenyOrL7], reasonSelectorDenyOrL7)
	}

	l7 := strings.Replace(base, `toPorts: [{ports: [{port: "8080", protocol: TCP}]}]`,
		`toPorts: [{ports: [{port: "8080", protocol: TCP}], rules: {http: [{method: GET}]}}]`, 1)
	narrowed := strings.Replace(l7, sel, "matchLabels: {app: api, tier: web}", 1)
	expect(t, "endpointSelector narrowed on a rule with an L7 http rule",
		labels(t, Input{Old: spec(cnp(t, l7), nil), New: spec(cnp(t, narrowed), nil)}), DenyOrL7, Narrowing)

	nodeDeny := "nodeSelector: {matchLabels: {role: db}}\ningress: [{fromEntities: [cluster]}]\ningressDeny: [{fromEntities: [world]}]\n"
	nodeChanged := strings.Replace(nodeDeny, "matchLabels: {role: db}", "matchLabels: {role: db, zone: a}", 1)
	expect(t, "nodeSelector changed on a rule with deny",
		labels(t, Input{Old: spec(cnp(t, nodeDeny), nil), New: spec(cnp(t, nodeChanged), nil)}), DenyOrL7, Narrowing)
	expect(t, "nodeSelector changed back on a rule with deny",
		labels(t, Input{Old: spec(cnp(t, nodeChanged), nil), New: spec(cnp(t, nodeDeny), nil)}), DenyOrL7, SelectorAdds)

	// A rule with neither deny nor L7 rules keeps today's labels.
	old := spec(cnp(t, base), nil)
	expect(t, "widened, neither", labels(t, Input{Old: old, New: spec(cnp(t, strings.Replace(base, sel, "matchLabels: {}", 1)), nil)}), SelectorAdds)
	expect(t, "narrowed, neither", labels(t, Input{Old: old, New: spec(cnp(t, strings.Replace(base, sel, "matchLabels: {app: api, tier: web}", 1)), nil)}), Narrowing)
	expect(t, "swapped, neither", labels(t, Input{Old: old, New: spec(cnp(t, strings.Replace(base, sel, "matchLabels: {app: other}", 1)), nil)}), Narrowing, SelectorAdds)
}

// TestWidenOnlyIsMultisetContainment: "appended" means every old allow rule
// is still present, whatever the order (multiset containment), so a reorder
// with a new rule, or a rule inserted at the front, is still WidenOnly. A
// reorder alone changes nothing that enforces.
func TestWidenOnlyIsMultisetContainment(t *testing.T) {
	ruleA := "- fromEndpoints: [{matchLabels: {app: web}}]\n  toPorts: [{ports: [{port: \"8080\", protocol: TCP}]}]\n"
	ruleB := "- fromEndpoints: [{matchLabels: {app: batch}}]\n  toPorts: [{ports: [{port: \"9090\", protocol: TCP}]}]\n"
	ruleC := "- fromEndpoints: [{matchLabels: {app: cron}}]\n"
	ingress := func(rules ...string) *v1alpha1.ManagedPolicySpec {
		return spec(cnp(t, "endpointSelector: {matchLabels: {app: api}}\ningress:\n"+strings.Join(rules, "")), nil)
	}
	old := ingress(ruleA, ruleB)
	expect(t, "reordered, nothing added", labels(t, Input{Old: old, New: ingress(ruleB, ruleA)}))
	expect(t, "reordered and appended", labels(t, Input{Old: old, New: ingress(ruleB, ruleA, ruleC)}), WidenOnly)
	expect(t, "inserted at the front", labels(t, Input{Old: old, New: ingress(ruleC, ruleA, ruleB)}), WidenOnly)
	expect(t, "inserted in the middle", labels(t, Input{Old: old, New: ingress(ruleA, ruleC, ruleB)}), WidenOnly)
	expect(t, "one replaced", labels(t, Input{Old: old, New: ingress(ruleC, ruleA)}), Narrowing)
}

// TestToRequiresIsTreatedLikeFromRequires: toRequires on egress restricts
// other rules of the same endpoints as fromRequires does on ingress, so an
// allow rule that carries either is Narrowing when it is appended, changed
// or removed, for the same reason.
func TestToRequiresIsTreatedLikeFromRequires(t *testing.T) {
	for _, c := range []struct {
		field, plain, restricted string
	}{
		{"fromRequires",
			"endpointSelector: {matchLabels: {app: api}}\ningress:\n- fromEndpoints: [{matchLabels: {app: web}}]\n",
			"- fromEndpoints: [{matchLabels: {app: batch}}]\n  fromRequires: [{matchLabels: {env: prod}}]\n"},
		{"toRequires",
			"endpointSelector: {matchLabels: {app: api}}\negress:\n- toEndpoints: [{matchLabels: {app: db}}]\n",
			"- toEndpoints: [{matchLabels: {app: cache}}]\n  toRequires: [{matchLabels: {env: prod}}]\n"},
	} {
		with := c.plain + c.restricted
		changed := strings.Replace(with, "env: prod", "env: staging", 1)
		for name, pair := range map[string][2]string{
			"appended": {c.plain, with},
			"changed":  {with, changed},
			"removed":  {with, c.plain},
		} {
			in := Input{Old: spec(cnp(t, pair[0]), nil), New: spec(cnp(t, pair[1]), nil)}
			expect(t, c.field+" rule "+name, labels(t, in), Narrowing)
			r, err := Classify(in)
			if err != nil {
				t.Fatal(err)
			}
			if r.Reasons[Narrowing] != reasonRestrictive {
				t.Errorf("%s rule %s: Narrowing reason = %q, want %q", c.field, name, r.Reasons[Narrowing], reasonRestrictive)
			}
		}
	}
}

func TestEgressOnlyWidenOnly(t *testing.T) {
	ruleA := "- toEndpoints: [{matchLabels: {app: db}}]\n  toPorts: [{ports: [{port: \"5432\", protocol: TCP}]}]\n"
	ruleB := "- toEndpoints: [{matchLabels: {app: cache}}]\n  toPorts: [{ports: [{port: \"6379\", protocol: TCP}]}]\n"
	egress := func(rules ...string) *v1alpha1.ManagedPolicySpec {
		return spec(cnp(t, "endpointSelector: {matchLabels: {app: api}}\negress:\n"+strings.Join(rules, "")), nil)
	}
	expect(t, "egress allow appended", labels(t, Input{Old: egress(ruleA), New: egress(ruleA, ruleB)}), WidenOnly)
	expect(t, "egress allow inserted at the front", labels(t, Input{Old: egress(ruleA), New: egress(ruleB, ruleA)}), WidenOnly)
	expect(t, "egress allow changed", labels(t, Input{Old: egress(ruleA), New: egress(ruleB)}), Narrowing)
}

// TestDefaultDenyFlips: turning a direction's default-deny off is Narrowing,
// turning it on is SelectorAdds (its endpoints flip to default-deny), on
// either direction. An explicit true is the default and changes nothing.
func TestDefaultDenyFlips(t *testing.T) {
	both := base + "egress: [{toEndpoints: [{matchLabels: {app: db}}]}]\n"
	for _, side := range []string{"ingress", "egress"} {
		off := both + "enableDefaultDeny: {" + side + ": false}\n"
		on := both + "enableDefaultDeny: {" + side + ": true}\n"
		for _, c := range []struct {
			name     string
			old, new string
			want     Label
			reason   string
		}{
			{side + " default-deny turned off", both, off, Narrowing, reasonSideLost},
			{side + " default-deny turned on", off, both, SelectorAdds, reasonSideGained},
			{side + " default-deny turned on explicitly", off, on, SelectorAdds, reasonSideGained},
		} {
			in := Input{Old: spec(cnp(t, c.old), nil), New: spec(cnp(t, c.new), nil)}
			expect(t, c.name, labels(t, in), c.want)
			r, err := Classify(in)
			if err != nil {
				t.Fatal(err)
			}
			if r.Reasons[c.want] != c.reason {
				t.Errorf("%s: %s reason = %q, want %q", c.name, c.want, r.Reasons[c.want], c.reason)
			}
		}
		expect(t, side+" default-deny true is the default", labels(t, Input{Old: spec(cnp(t, both), nil), New: spec(cnp(t, on), nil)}))
	}
}

// TestNodeSelectorChanges covers a nodeSelector change on a rule with
// neither deny nor L7 rules (TestSelectorChangeMovesDenyOrL7 covers those):
// it is labelled as an endpointSelector change is.
func TestNodeSelectorChanges(t *testing.T) {
	ccnp := func(specYAML string) *v1alpha1.ManagedPolicySpec {
		r := cnp(t, specYAML)
		r.Raw = []byte(strings.Replace(string(r.Raw), `"CiliumNetworkPolicy"`, `"CiliumClusterwideNetworkPolicy"`, 1))
		return spec(r, nil)
	}
	sel := "matchLabels: {role: db}"
	node := "nodeSelector: {" + sel + "}\ningress: [{fromEntities: [cluster]}]\n"
	old := ccnp(node)
	expect(t, "nodeSelector narrower", labels(t, Input{Old: old, New: ccnp(strings.Replace(node, sel, "matchLabels: {role: db, zone: a}", 1))}), Narrowing)
	expect(t, "nodeSelector broader", labels(t, Input{Old: old, New: ccnp(strings.Replace(node, sel, "matchLabels: {}", 1))}), SelectorAdds)
	expect(t, "nodeSelector swapped", labels(t, Input{Old: old, New: ccnp(strings.Replace(node, sel, "matchLabels: {role: web}", 1))}), Narrowing, SelectorAdds)
	expect(t, "nodeSelector in another form", labels(t, Input{Old: old, New: ccnp(strings.Replace(node, sel, "matchExpressions: [{key: role, operator: In, values: [db]}]", 1))}))
}
