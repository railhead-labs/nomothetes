package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
