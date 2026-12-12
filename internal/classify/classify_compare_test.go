package classify

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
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
