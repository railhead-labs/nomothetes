package render

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

var (
	mpOwner  = Owner{Kind: v1alpha1.KindManagedPolicy, Namespace: "shop", Name: "api", UID: "6f1c2a7e-0000-4000-8000-000000000001"}
	cmpOwner = Owner{Kind: v1alpha1.KindClusterManagedPolicy, Name: "deny-world", UID: "9a02c3d4-0000-4000-8000-000000000002"}
)

func TestCopiedLabel(t *testing.T) {
	for key, want := range map[string]bool{
		"app":                              true,
		"app.kubernetes.io/name":           true,
		"team.example.com/owner":           true,
		"nomothetes.io.example.com/x":      true, // the prefix ends in .example.com
		"nomothetes.io":                    true, // a name without prefix
		"app.kubernetes.io/managed-by":     false,
		"policy.nomothetes.io/owner":       false,
		"policy.nomothetes.io/protected":   false,
		"policy.nomothetes.io/adoptable":   false,
		"nomothetes.io/anything":           false,
		"evil.team.nomothetes.io/anything": false,
		"x.nomothetes.io/y":                false,
	} {
		if got := CopiedLabel(key); got != want {
			t.Errorf("CopiedLabel(%q) = %v, want %v", key, got, want)
		}
	}
}

func TestCheckOwner(t *testing.T) {
	if err := checkOwner(mpOwner); err != nil {
		t.Fatalf("valid MP owner: %v", err)
	}
	if err := checkOwner(cmpOwner); err != nil {
		t.Fatalf("valid CMP owner: %v", err)
	}
	for name, o := range map[string]Owner{
		"MP without namespace": {Kind: v1alpha1.KindManagedPolicy, Name: "a"},
		"CMP with namespace":   {Kind: v1alpha1.KindClusterManagedPolicy, Namespace: "x", Name: "a"},
		"other kind":           {Kind: "Deployment", Namespace: "x", Name: "a"},
		"no name":              {Kind: v1alpha1.KindManagedPolicy, Namespace: "x"},
	} {
		err := checkOwner(o)
		if err == nil || IsInvalidSpec(err) {
			t.Errorf("%s: want a plain error, got %v", name, err)
		}
	}
	long := Owner{Kind: v1alpha1.KindManagedPolicy, Namespace: strings.Repeat("n", 32), Name: strings.Repeat("m", 31)}
	var ise *InvalidSpecError
	if err := checkOwner(long); !errors.As(err, &ise) || ise.Path != "metadata.name" {
		t.Fatalf("64-character owner value: %v", err)
	}
	long.Namespace = strings.Repeat("n", 31)
	if err := checkOwner(long); err != nil {
		t.Fatalf("63-character owner value must fit: %v", err)
	}
}

func TestChildMetaKeepsOnlyAllowedMetadata(t *testing.T) {
	embedded := map[string]any{"metadata": map[string]any{
		"name":            "api",
		"namespace":       "shop",
		"uid":             "u",
		"resourceVersion": "7",
		"annotations":     map[string]any{"a": "b"},
		"labels": map[string]any{
			"app":                          "api",
			"app.kubernetes.io/managed-by": "helm",
			"policy.nomothetes.io/owner":   "other.owner",
		},
	}}
	got, err := childMeta(mpOwner, embedded, "spec.resource")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"name":      "api",
		"namespace": "shop",
		"labels": map[string]any{
			"app":                          "api",
			"app.kubernetes.io/managed-by": "nomothetes",
			"policy.nomothetes.io/owner":   "shop.api",
		},
		"ownerReferences": []any{map[string]any{
			"apiVersion":         "policy.nomothetes.io/v1alpha1",
			"kind":               "ManagedPolicy",
			"name":               "api",
			"uid":                "6f1c2a7e-0000-4000-8000-000000000001",
			"controller":         true,
			"blockOwnerDeletion": true,
		}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("childMeta =\n%#v\nwant\n%#v", got, want)
	}
}

func TestChildMetaWithoutMetadataOrUID(t *testing.T) {
	o := cmpOwner
	o.UID = ""
	got, err := childMeta(o, map[string]any{}, "spec.candidate")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["namespace"]; ok {
		t.Error("a ClusterManagedPolicy child has no namespace")
	}
	if _, ok := got["ownerReferences"]; ok {
		t.Error("no owner uid means no ownerReferences")
	}
	if got["name"] != "deny-world" {
		t.Errorf("name = %v", got["name"])
	}
}

func TestChildMetaRefusals(t *testing.T) {
	cases := []struct {
		name  string
		owner Owner
		md    any
		path  string
	}{
		{"metadata not an object", mpOwner, "x", "spec.resource.metadata"},
		{"other name", mpOwner, map[string]any{"name": "other"}, "spec.resource.metadata.name"},
		{"generateName", mpOwner, map[string]any{"generateName": "api-"}, "spec.resource.metadata.generateName"},
		{"other namespace", mpOwner, map[string]any{"namespace": "other"}, "spec.resource.metadata.namespace"},
		{"namespace in a CMP", cmpOwner, map[string]any{"namespace": "shop"}, "spec.resource.metadata.namespace"},
		{"finalizers", mpOwner, map[string]any{"finalizers": []any{"x"}}, "spec.resource.metadata.finalizers"},
		{"ownerReferences", mpOwner, map[string]any{"ownerReferences": []any{map[string]any{"kind": "Deployment"}}}, "spec.resource.metadata.ownerReferences"},
		{"labels not a map", mpOwner, map[string]any{"labels": []any{}}, "spec.resource.metadata.labels"},
		{"label value not a string", mpOwner, map[string]any{"labels": map[string]any{"version": int64(1)}}, "spec.resource.metadata.labels"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := childMeta(c.owner, map[string]any{"metadata": c.md}, "spec.resource")
			var ise *InvalidSpecError
			if !errors.As(err, &ise) || ise.Path != c.path {
				t.Fatalf("childMeta = %v, want InvalidSpec at %s", err, c.path)
			}
		})
	}
}

func TestChildMetaAcceptsEmptyLists(t *testing.T) {
	md := map[string]any{"finalizers": []any{}, "ownerReferences": nil, "name": "", "namespace": ""}
	if _, err := childMeta(mpOwner, map[string]any{"metadata": md}, "spec.resource"); err != nil {
		t.Fatalf("empty finalizers, null ownerReferences and empty name/namespace must pass: %v", err)
	}
}
