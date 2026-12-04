package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

const multi = `# a leading comment
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: api-ingress
  namespace: shop
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: api-ingress}
    spec:
      endpointSelector: {matchLabels: {app: api}}
      ingress: [{}]
---
# only a comment
---
apiVersion: policy.nomothetes.io/v1alpha1
kind: ClusterManagedPolicy
metadata:
  name: deny-world
spec:
  resource:
    apiVersion: cilium.io/v2
    kind: CiliumClusterwideNetworkPolicy
    metadata: {name: deny-world}
    spec: {endpointSelector: {}, egress: [{}]}
--- # a separator with a comment
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata: {name: raw}
spec: {endpointSelector: {}}
---
apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata: {name: typo, namespace: shop}
spec:
  candidat: {}
---
key: [unclosed
`

func TestParseMultiDocument(t *testing.T) {
	docs := Parse("p.yaml", []byte(multi))
	if len(docs) != 5 {
		t.Fatalf("got %d documents, want 5 (the comment-only one is skipped)", len(docs))
	}

	mp, ok := docs[0].Policy.(*v1alpha1.ManagedPolicy)
	if !ok || docs[0].Err != nil {
		t.Fatalf("doc 0: policy=%T err=%v", docs[0].Policy, docs[0].Err)
	}
	if mp.Name != "api-ingress" || mp.Spec.Candidate == nil || docs[0].Line != 2 || docs[0].Index != 0 {
		t.Fatalf("doc 0 = %+v line %d", mp.ObjectMeta, docs[0].Line)
	}

	if _, ok := docs[1].Policy.(*v1alpha1.ClusterManagedPolicy); !ok || docs[1].Line != 18 || docs[1].Index != 2 {
		t.Fatalf("doc 1: policy=%T line=%d index=%d", docs[1].Policy, docs[1].Line, docs[1].Index)
	}

	if docs[2].Policy != nil || docs[2].Object == nil || docs[2].Object.GetKind() != "CiliumNetworkPolicy" || docs[2].Err != nil {
		t.Fatalf("doc 2 must be a plain object: %+v", docs[2])
	}

	if docs[3].Err == nil || !strings.Contains(docs[3].Err.Error(), "candidat") {
		t.Fatalf("doc 3 must fail strict decoding on the unknown field, err = %v", docs[3].Err)
	}
	if docs[3].Object == nil {
		t.Fatal("doc 3 must still carry the generic object")
	}

	if docs[4].Err == nil || docs[4].Object != nil {
		t.Fatalf("doc 4 must fail to parse: %+v", docs[4])
	}
}

func TestParseRejectsDuplicateKeys(t *testing.T) {
	docs := Parse("d.yaml", []byte("apiVersion: v1\nkind: ConfigMap\nkind: Secret\nmetadata: {name: x}\n"))
	if len(docs) != 1 || docs[0].Err == nil {
		t.Fatalf("duplicate keys must be an error: %+v", docs)
	}
}

func TestParseRejectsOtherPolicyVersions(t *testing.T) {
	docs := Parse("v.yaml", []byte("apiVersion: policy.nomothetes.io/v1\nkind: ManagedPolicy\nmetadata: {name: x}\n"))
	if docs[0].Err == nil || docs[0].Policy != nil {
		t.Fatalf("an unknown policy.nomothetes.io version must be an error: %+v", docs[0])
	}
}

func TestReadPaths(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "shop")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(sub, "b.yaml"), "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: b}\n")
	write(filepath.Join(dir, "a.yml"), "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n")
	write(filepath.Join(dir, "notes.txt"), "ignored")

	docs, err := ReadPaths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 || docs[0].Object.GetName() != "a" || docs[1].Object.GetName() != "b" {
		t.Fatalf("ReadPaths = %+v", docs)
	}
	if _, err := ReadPaths([]string{filepath.Join(dir, "missing.yaml")}); err == nil {
		t.Fatal("a missing path must be an error")
	}
}

func TestReadFileRejectsLargeFiles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.yaml")
	if err := os.WriteFile(p, make([]byte, MaxFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(p); err == nil {
		t.Fatal("a file over MaxFileBytes must be an error")
	}
}

func TestParseRejectsCaseFoldedKeys(t *testing.T) {
	const head = "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\n"
	const cnp = "{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: hidden}, spec: {endpointSelector: {}}}"
	for _, c := range []struct{ name, yaml, field string }{
		{"Spec only", head + "metadata: {name: x, namespace: shop}\nSpec: {candidate: " + cnp + "}\n", `"Spec"`},
		{"spec and Spec", head + "metadata: {name: x, namespace: shop}\nspec: {resource: " + cnp + "}\nSpec: {candidate: " + cnp + "}\n", `"Spec"`},
		{"metadata.Namespace", head + "metadata: {name: x, namespace: shop, Namespace: other}\nspec: {}\n", `"metadata.Namespace"`},
		{"Kind", head + "Kind: ClusterManagedPolicy\nmetadata: {name: x, namespace: shop}\nspec: {}\n", `"Kind"`},
	} {
		docs := Parse("c.yaml", []byte(c.yaml))
		if len(docs) != 1 || docs[0].Err == nil || docs[0].Policy != nil {
			t.Fatalf("%s: a case-folded key must be an error: %+v", c.name, docs)
		}
		if !strings.Contains(docs[0].Err.Error(), c.field) {
			t.Errorf("%s: err = %v, want it to name %s", c.name, docs[0].Err, c.field)
		}
	}
}

func TestParseDoesNotEchoKindlessDocuments(t *testing.T) {
	for _, in := range []string{
		`{"type":"service_account","private_key":"SECRETSECRET"}`,
		"apiVersion: v1\nkind: 5\ndata: SECRETSECRET\n",
	} {
		docs := Parse("p.json", []byte(in))
		if len(docs) != 1 || docs[0].Err == nil {
			t.Fatalf("a document without a string kind must be an error: %+v", docs)
		}
		if strings.Contains(docs[0].Err.Error(), "SECRET") {
			t.Errorf("Err quotes the document: %v", docs[0].Err)
		}
	}
}

func TestReadFileRejectsNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(fifo, filepath.Join(dir, "x.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, read := range []func() error{
		func() error { _, err := ReadFile(fifo); return err },
		func() error { _, err := ReadFile(filepath.Join(dir, "d.yaml")); return err },
		func() error { _, err := ReadPaths([]string{dir}); return err },
	} {
		done := make(chan error, 1)
		go func() { done <- read() }()
		select {
		case err := <-done:
			if err == nil {
				t.Error("a FIFO or directory must be an error")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reading a FIFO with no writer must not block")
		}
	}
}

func TestReadPathsFollowsSymlinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "deploy", "policies")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "a.yaml"), []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "policies")
	if err := os.Symlink(filepath.Join("deploy", "policies"), link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.yaml", filepath.Join(target, "b.yaml")); err != nil {
		t.Fatal(err)
	}
	docs, err := ReadPaths([]string{link})
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 2 || docs[0].Path != filepath.Join(link, "a.yaml") || docs[1].Path != filepath.Join(link, "b.yaml") {
		t.Fatalf("a symlinked directory must be walked: %+v", docs)
	}
}

func TestParseRejectsContentAfterSeparator(t *testing.T) {
	const hidden = "--- {apiVersion: policy.nomothetes.io/v1alpha1, kind: ManagedPolicy, metadata: {name: hidden, namespace: shop}, spec: {}}\n"
	const cm = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"
	for _, c := range []struct {
		name, yaml      string
		want, line, idx int
	}{
		{"first line", hidden, 1, 1, 0},
		{"between documents", cm + hidden, 2, 4, 1},
		{"before a document", hidden + cm, 1, 1, 0},
		{"CRLF", cm + strings.TrimSuffix(hidden, "\n") + "\r\n", 2, 4, 1},
		{"tag with block content", cm + "--- !!map\n" + cm, 2, 4, 1},
	} {
		docs := Parse("s.yaml", []byte(c.yaml))
		if len(docs) != c.want {
			t.Fatalf("%s: got %d documents, want %d: %+v", c.name, len(docs), c.want, docs)
		}
		for _, d := range docs[:c.want-1] {
			if d.Err != nil || d.Object.GetKind() != "ConfigMap" {
				t.Fatalf("%s: the ConfigMap must parse: %+v", c.name, d)
			}
		}
		d := docs[c.want-1]
		if d.Err == nil || d.Object != nil || d.Policy != nil {
			t.Fatalf("%s: content after --- must be an error: %+v", c.name, d)
		}
		if !strings.Contains(d.Err.Error(), "content after the --- separator") || strings.Contains(d.Err.Error(), "hidden") {
			t.Errorf("%s: err = %v", c.name, d.Err)
		}
		if d.Line != c.line || d.Index != c.idx {
			t.Errorf("%s: line %d index %d, want line %d index %d", c.name, d.Line, d.Index, c.line, c.idx)
		}
	}
}

func TestParseRejectsObjectsWithoutSeparator(t *testing.T) {
	const cm = `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"a"}}`
	const mpJSON = `{"apiVersion":"policy.nomothetes.io/v1alpha1","kind":"ManagedPolicy","metadata":{"name":"hidden","namespace":"shop"},"spec":{}}`
	const mpYAML = "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata: {name: hidden, namespace: shop}\nspec: {}\n"
	const yamlCM = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"
	for _, c := range []struct {
		name, in        string
		want, line, idx int
	}{
		{"adjacent JSON objects", cm + mpJSON + "\n", 1, 1, 0},
		{"JSON objects on separate lines", cm + "\n" + mpJSON + "\n", 1, 1, 0},
		{"JSON object then YAML", cm + "\n" + mpYAML, 1, 1, 0},
		{"between documents", yamlCM + "---\n" + cm + "\n" + mpJSON + "\n", 2, 5, 1},
	} {
		docs := Parse("x.json", []byte(c.in))
		if len(docs) != c.want {
			t.Fatalf("%s: got %d documents, want %d: %+v", c.name, len(docs), c.want, docs)
		}
		d := docs[c.want-1]
		if d.Err == nil || d.Object != nil || d.Policy != nil {
			t.Fatalf("%s: several objects without --- must be an error: %+v", c.name, d)
		}
		if !strings.Contains(d.Err.Error(), "2 objects without a --- separator") || strings.Contains(d.Err.Error(), "hidden") {
			t.Errorf("%s: err = %v", c.name, d.Err)
		}
		if d.Line != c.line || d.Index != c.idx {
			t.Errorf("%s: line %d index %d, want line %d index %d", c.name, d.Line, d.Index, c.line, c.idx)
		}
	}
	// kubectl skips null and comments, so these are still one object.
	for _, in := range []string{cm + " # a comment\n", cm + "\n# a comment\n", cm + "\nnull\n"} {
		docs := Parse("x.json", []byte(in))
		if len(docs) != 1 || docs[0].Err != nil || docs[0].Object.GetName() != "a" {
			t.Errorf("%q must parse as one object: %+v", in, docs)
		}
	}
}

func TestParseRejectsListObjects(t *testing.T) {
	for _, in := range []string{
		"apiVersion: v1\nkind: List\nitems:\n- apiVersion: policy.nomothetes.io/v1alpha1\n  kind: ManagedPolicy\n  metadata: {name: hidden, namespace: shop}\n  spec: {}\n",
		`{"apiVersion":"v1","kind":"ConfigMapList","items":[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"hidden"}}]}`,
	} {
		docs := Parse("l.yaml", []byte(in))
		if len(docs) != 1 || docs[0].Err == nil || docs[0].Object != nil || docs[0].Policy != nil {
			t.Fatalf("a list object must be an error: %+v", docs)
		}
		if err := docs[0].Err.Error(); err != "document 0: list objects are not supported; put each object in its own document" {
			t.Errorf("err = %v", err)
		}
	}
}

func TestParseRejectsKeysThatConvertToTheSameJSONKey(t *testing.T) {
	const want = `document 0: two keys convert to the same JSON key, such as 1 and "1"`
	for _, in := range []string{
		"apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata: {name: x, namespace: shop, labels: {1: allow, \"1\": deny}}\nspec: {}\n",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\ndata: {true: a, \"true\": b}\n",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\ndata: {1.0: a, 1: b}\n",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\ndata: {0.1: a, 0.10000000001: b}\n",
	} {
		docs := Parse("k.yaml", []byte(in))
		if len(docs) != 1 || docs[0].Err == nil || docs[0].Object != nil || docs[0].Policy != nil {
			t.Fatalf("%q: colliding keys must be an error: %+v", in, docs)
		}
		if err := docs[0].Err.Error(); err != want {
			t.Errorf("%q: err = %v, want %v", in, err, want)
		}
	}
	// Anchors, aliases, merge keys and nulls do not collide.
	docs := Parse("k.yaml", []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n  labels: &l {app: api, tier: web}\n  annotations: {<<: *l, extra: x}\ndata: {a: null, b: &s v, c: *s, 1: one}\n"))
	if len(docs) != 1 || docs[0].Err != nil {
		t.Fatalf("anchors, aliases, merge keys and nulls must parse: %+v", docs)
	}
	if a := docs[0].Object.GetAnnotations(); len(a) != 3 || a["app"] != "api" || a["extra"] != "x" {
		t.Errorf("annotations = %v", a)
	}
	if d, _ := docs[0].Object.Object["data"].(map[string]any); len(d) != 4 || d["a"] != nil || d["c"] != "v" || d["1"] != "one" {
		t.Errorf("data = %v", d)
	}
}
