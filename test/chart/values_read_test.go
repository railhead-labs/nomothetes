package chart

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// valueLeaves returns the dotted path of every leaf in values.yaml. A list is
// a leaf, and so is every key under an opaque map (resources is passed to
// the Deployment whole). An empty map ({}) is a leaf too, or it would never
// be checked.
func valueLeaves(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values map[string]any
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	opaque := map[string]bool{"resources": true}
	var out []string
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, v := range m {
			p := k
			if prefix != "" {
				p = prefix + "." + k
			}
			if sub, ok := v.(map[string]any); ok && len(sub) > 0 && !opaque[p] {
				walk(p, sub)
				continue
			}
			out = append(out, p)
		}
	}
	walk("", values)
	sort.Strings(out)
	return out
}

func templateText(t *testing.T) string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(chartDir, "templates", "*"))
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(data)
	}
	return b.String()
}

// Design §15 #27: every chart value is read; unread ones fail CI.
func TestEveryValueIsRead(t *testing.T) {
	text := templateText(t)
	for _, leaf := range valueLeaves(t) {
		re := regexp.MustCompile(`\.Values\.` + regexp.QuoteMeta(leaf) + `\b`)
		if !re.MatchString(text) {
			t.Errorf("value %s is not read by any template", leaf)
		}
	}
}

func TestEveryReadValueExists(t *testing.T) {
	leaves := valueLeaves(t)
	refs := regexp.MustCompile(`\.Values\.([A-Za-z0-9_.]+)`).FindAllStringSubmatch(templateText(t), -1)
	for _, r := range refs {
		path := strings.TrimSuffix(r[1], ".")
		ok := slices.ContainsFunc(leaves, func(l string) bool { return l == path || strings.HasPrefix(l, path+".") })
		if !ok {
			t.Errorf("templates read .Values.%s, which values.yaml does not define", path)
		}
	}
}

// Every value is described by the schema, which rejects unknown keys.
func TestSchemaDescribesEveryValue(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(chartDir, "values.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := yaml.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	for _, leaf := range valueLeaves(t) {
		node := schema
		for _, part := range strings.Split(leaf, ".") {
			props, _ := node["properties"].(map[string]any)
			next, ok := props[part].(map[string]any)
			if !ok {
				t.Errorf("values.schema.json does not describe %s", leaf)
				break
			}
			node = next
		}
	}
}
