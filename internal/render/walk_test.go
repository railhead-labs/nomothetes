package render

import (
	"errors"
	"testing"
)

func TestRulesOfSpecThenSpecs(t *testing.T) {
	obj := map[string]any{
		"spec":  map[string]any{"description": "a"},
		"specs": []any{map[string]any{"description": "b"}, map[string]any{"description": "c"}},
	}
	rules, err := rulesOf(obj, "spec.resource")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, r := range rules {
		paths = append(paths, r.path+"="+r.m["description"].(string))
	}
	if len(paths) != 3 || paths[0] != "spec=a" || paths[1] != "specs[0]=b" || paths[2] != "specs[1]=c" {
		t.Fatalf("rulesOf = %v", paths)
	}
	rules[1].m["description"] = "changed"
	if obj["specs"].([]any)[0].(map[string]any)["description"] != "changed" {
		t.Fatal("changes to a rule must write through to the object")
	}
}

func TestRulesOfAbsentOrNull(t *testing.T) {
	rules, err := rulesOf(map[string]any{"spec": nil}, "x")
	if err != nil || len(rules) != 0 {
		t.Fatalf("rulesOf(null spec) = %v, %v", rules, err)
	}
}

func TestRulesOfWrongTypesAreInvalidSpec(t *testing.T) {
	cases := []struct {
		obj  map[string]any
		path string
	}{
		{map[string]any{"spec": "text"}, "spec.candidate.spec"},
		{map[string]any{"specs": map[string]any{}}, "spec.candidate.specs"},
		{map[string]any{"specs": []any{map[string]any{}, "text"}}, "spec.candidate.specs[1]"},
	}
	for _, c := range cases {
		_, err := rulesOf(c.obj, "spec.candidate")
		var ise *InvalidSpecError
		if !errors.As(err, &ise) || ise.Path != c.path {
			t.Errorf("rulesOf(%v) = %v, want InvalidSpec at %s", c.obj, err, c.path)
		}
	}
}

func TestMapListAndOptMap(t *testing.T) {
	m := map[string]any{"l": []any{map[string]any{"a": "1"}}, "o": map[string]any{}, "bad": []any{"x"}}
	l, err := mapList(m, "l", "p.l")
	if err != nil || len(l) != 1 || l[0]["a"] != "1" {
		t.Fatalf("mapList = %v, %v", l, err)
	}
	if l, err := mapList(m, "absent", "p.absent"); err != nil || l != nil {
		t.Fatalf("absent list = %v, %v", l, err)
	}
	if _, err := mapList(m, "bad", "p.bad"); err == nil || err.Error() != "p.bad[0]: must be an object" {
		t.Fatalf("bad list error = %v", err)
	}
	if _, ok, err := optMap(m, "o", "p.o"); !ok || err != nil {
		t.Fatalf("optMap = %v, %v", ok, err)
	}
	if _, _, err := optMap(m, "l", "p.l"); err == nil || err.Error() != "p.l: must be an object" {
		t.Fatalf("optMap on a list = %v", err)
	}
}

func TestPathHelpers(t *testing.T) {
	if join("", "spec") != "spec" || join("spec.resource", "spec") != "spec.resource.spec" || join("a", "") != "a" {
		t.Fatal("join is wrong")
	}
	if at("spec.ingress", 2) != "spec.ingress[2]" {
		t.Fatal("at is wrong")
	}
}
