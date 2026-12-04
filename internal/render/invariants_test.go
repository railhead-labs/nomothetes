package render

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// TestInvariants checks rules that must hold for every golden case, whatever
// the golden files say. A wrong golden file cannot hide a broken rule here.
func TestInvariants(t *testing.T) {
	cases, err := filepath.Glob(filepath.Join("testdata", "cases", "*.yaml"))
	if err != nil || len(cases) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	for _, path := range cases {
		t.Run(strings.TrimSuffix(filepath.Base(path), ".yaml"), func(t *testing.T) {
			p, opts := loadCase(t, path)
			owner := OwnerOf(p)
			r, err := Render(owner, p.PolicySpec(), opts)
			if err != nil {
				t.Fatalf("golden cases must render: %v", err)
			}
			for _, c := range r.Children() {
				checkCommon(t, owner, c)
			}
			if r.Candidate != nil {
				checkCandidate(t, owner, r.Candidate, r.Primary == nil)
			}
			if r.Primary != nil {
				if r.Primary.Object.GetName() != owner.Name {
					t.Errorf("primary name %q, want %q", r.Primary.Object.GetName(), owner.Name)
				}
				probe, err := Probe(r.Primary)
				if err != nil {
					t.Fatal(err)
				}
				checkCommon(t, owner, probe)
				checkProbe(t, owner, probe)
			}
		})
	}
}

func checkCommon(t *testing.T, owner Owner, c *Child) {
	t.Helper()
	o := c.Object
	labels := o.GetLabels()
	if labels[v1alpha1.LabelManagedBy] != v1alpha1.LabelManagedByValue || labels[v1alpha1.LabelOwner] != owner.LabelValue() {
		t.Errorf("%s: managed labels = %v", c.Role, labels)
	}
	for k := range labels {
		if k != v1alpha1.LabelManagedBy && k != v1alpha1.LabelOwner && !CopiedLabel(k) {
			t.Errorf("%s: label %q must not be on a child", c.Role, k)
		}
	}
	if o.GetNamespace() != owner.Namespace {
		t.Errorf("%s: namespace %q, want %q", c.Role, o.GetNamespace(), owner.Namespace)
	}
	refs := o.GetOwnerReferences()
	wantRef := owner.OwnerReference()
	switch {
	case wantRef == nil && len(refs) != 0:
		t.Errorf("%s: no owner uid, but ownerReferences = %+v", c.Role, refs)
	case wantRef != nil && (len(refs) != 1 || refs[0].UID != wantRef.UID || refs[0].Controller == nil || !*refs[0].Controller):
		t.Errorf("%s: ownerReferences = %+v, want one controller reference to %s", c.Role, refs, wantRef.UID)
	}
	if len(o.GetAnnotations()) != 0 || len(o.GetFinalizers()) != 0 {
		t.Errorf("%s: annotations or finalizers set", c.Role)
	}
	for k := range o.Object {
		if k != "apiVersion" && k != "kind" && k != "metadata" && k != "spec" && k != "specs" {
			t.Errorf("%s: unexpected top-level field %q", c.Role, k)
		}
	}
	if h, _ := ContentHash(o); c.RenderedHash != h {
		t.Errorf("%s: RenderedHash %s, ContentHash %s", c.Role, c.RenderedHash, h)
	}
}

func checkCandidate(t *testing.T, owner Owner, c *Child, firstPolicy bool) {
	t.Helper()
	if want, _ := CandidateName(owner.Name, c.RenderedHash); c.Object.GetName() != want || !IsReservedName(want) {
		t.Errorf("candidate name %q, want %q", c.Object.GetName(), want)
	}
	rules, err := rulesOf(c.Object.Object, "")
	if err != nil || len(rules) == 0 {
		t.Fatalf("candidate rules: %v", err)
	}
	for _, r := range rules {
		for _, deny := range []string{fieldIngressDeny, fieldEgressDeny} {
			if _, ok := r.m[deny]; ok {
				t.Errorf("%s: %s must be removed", r.path, deny)
			}
		}
		edd, _ := r.m[fieldEnableDefaultDeny].(map[string]any)
		if edd["ingress"] != false || edd["egress"] != false || len(edd) != 2 {
			t.Errorf("%s: enableDefaultDeny = %v", r.path, edd)
		}
		log, _ := r.m[fieldLog].(map[string]any)
		if log["value"] != CandidateLogValue(owner.UID) {
			t.Errorf("%s: log = %v", r.path, log)
		}
		ingress, _ := r.m[fieldIngress].([]any)
		egress, _ := r.m[fieldEgress].([]any)
		if len(ingress) == 0 && len(egress) == 0 {
			t.Errorf("%s: no rule list left; the CRD would reject the candidate", r.path)
		}
		if _, ok := r.m[fieldNodeSelector]; ok {
			t.Errorf("%s: a candidate must not have nodeSelector", r.path)
		}
	}
	if firstPolicy {
		dnsStar := map[string]any{"dns": []any{map[string]any{"matchPattern": "*"}}}
		walkPortRules(t, c.Object, func(pr map[string]any) {
			kind, _, err := l7Type(pr, "")
			if err != nil {
				t.Fatal(err)
			}
			if kind != L7None && !reflect.DeepEqual(pr[fieldRules], dnsStar) {
				t.Errorf("a first-policy candidate keeps only DNS matchPattern \"*\" as L7, got %v", pr[fieldRules])
			}
			for _, f := range proxyFields {
				if _, ok := pr[f]; ok {
					t.Errorf("a first-policy candidate must not keep %s", f)
				}
			}
		})
	}
}

func checkProbe(t *testing.T, owner Owner, p *Child) {
	t.Helper()
	if p.Role != v1alpha1.RoleProbe || p.Object.GetName() != ProbeName(owner.Name) {
		t.Errorf("probe = %s %s", p.Role, p.Object.GetName())
	}
	rules, err := rulesOf(p.Object.Object, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		found := 0
		for _, f := range []string{fieldEndpointSelector, fieldNodeSelector} {
			sel, ok := r.m[f].(map[string]any)
			if !ok {
				continue
			}
			found++
			exprs, _ := sel["matchExpressions"].([]any)
			if len(exprs) < 2 {
				t.Fatalf("%s.%s has no unsatisfiable pair", r.path, f)
			}
			in, _ := exprs[len(exprs)-2].(map[string]any)
			dne, _ := exprs[len(exprs)-1].(map[string]any)
			if in["key"] != ProbeSelectorKey || in["operator"] != "In" || dne["key"] != ProbeSelectorKey || dne["operator"] != "DoesNotExist" {
				t.Errorf("%s.%s ends with %v %v", r.path, f, in, dne)
			}
		}
		if found != 1 {
			t.Errorf("%s: %d selectors, want exactly 1", r.path, found)
		}
	}
}

// walkPortRules calls fn for every toPorts entry of every allow rule.
func walkPortRules(t *testing.T, u *unstructured.Unstructured, fn func(map[string]any)) {
	t.Helper()
	rules, err := rulesOf(u.Object, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		for _, dir := range []string{fieldIngress, fieldEgress} {
			allows, _ := mapList(r.m, dir, "")
			for _, a := range allows {
				ports, _ := mapList(a, fieldToPorts, "")
				for _, pr := range ports {
					fn(pr)
				}
			}
		}
	}
}
