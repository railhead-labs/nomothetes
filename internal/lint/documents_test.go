package lint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
)

// mpYAML is a valid ManagedPolicy whose candidate spec is the given YAML,
// indented under "spec:" of the candidate (6 spaces).
func mpYAML(name, namespace, candidateSpec string) string {
	return `apiVersion: policy.nomothetes.io/v1alpha1
kind: ManagedPolicy
metadata:
  name: ` + name + `
  namespace: ` + namespace + `
spec:
  candidate:
    apiVersion: cilium.io/v2
    kind: CiliumNetworkPolicy
    metadata: {name: ` + name + `}
    spec:
` + indent(candidateSpec, "      ")
}

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

const okSpec = `endpointSelector: {matchLabels: {app: api}}
ingress:
- fromEndpoints: [{matchLabels: {app: web}}]
  toPorts: [{ports: [{port: "8080", protocol: TCP}]}]
`

func lintText(t *testing.T, path, text string, opts Options) []findings.Finding {
	t.Helper()
	fs, err := Documents(manifest.Parse(path, []byte(text)), opts)
	if err != nil {
		t.Fatalf("Documents: %v", err)
	}
	return fs
}

func codes(fs []findings.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f.Code))
	}
	return out
}

func has(fs []findings.Finding, code findings.Code) bool {
	for _, f := range fs {
		if f.Code == code {
			return true
		}
	}
	return false
}

// findDetail returns the first finding with code whose detail contains part.
func findDetail(fs []findings.Finding, code findings.Code, part string) findings.Finding {
	for _, f := range fs {
		if f.Code == code && strings.Contains(f.Observed.Detail, part) {
			return f
		}
	}
	return findings.Finding{}
}

func find(fs []findings.Finding, code findings.Code) findings.Finding {
	for _, f := range fs {
		if f.Code == code {
			return f
		}
	}
	return findings.Finding{}
}

func TestValidPolicyHasNoFindings(t *testing.T) {
	fs := lintText(t, "p.yaml", mpYAML("api", "shop", okSpec), Options{})
	if len(fs) != 0 {
		t.Fatalf("findings = %v", fs)
	}
}

func TestPolicyWithoutNamespaceIsRendered(t *testing.T) {
	text := strings.Replace(mpYAML("api", "shop", okSpec), "  namespace: shop\n", "", 1)
	if fs := lintText(t, "p.yaml", text, Options{}); len(fs) != 0 {
		t.Fatalf("a file may leave the namespace to the applier: %v", fs)
	}
	clash := strings.Replace(text, "metadata: {name: api}", "metadata: {name: api, namespace: a}", 1)
	clash = strings.Replace(clash, "  candidate:", "  resource:\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api, namespace: b}\n    spec: {endpointSelector: {}, ingress: [{}]}\n  candidate:", 1)
	if fs := lintText(t, "p.yaml", clash, Options{}); !has(fs, findings.SPEC003) {
		t.Fatalf("embedded objects in two namespaces must be refused: %v", fs)
	}
}

func TestParseErrorIsSPEC001(t *testing.T) {
	fs := lintText(t, "bad.yaml", "apiVersion: v1\nkind: [unclosed\n", Options{})
	if len(fs) != 1 || fs[0].Code != findings.SPEC001 || fs[0].Observed.File != "bad.yaml" || fs[0].Line != 1 {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestSchemaAndCELViolationsAreSPEC002(t *testing.T) {
	typo := strings.Replace(mpYAML("api", "shop", okSpec), "endpointSelector", "endpointSelectr", 1)
	fs := lintText(t, "p.yaml", typo, Options{})
	if f := findDetail(fs, findings.SPEC002, "spec.candidate.spec.endpointSelectr: unknown field"); f.Code == "" {
		t.Fatalf("findings = %+v", fs)
	}
	wrongName := strings.Replace(mpYAML("api", "shop", okSpec), "metadata: {name: api}", "metadata: {name: other}", 1)
	fs = lintText(t, "p.yaml", wrongName, Options{})
	if f := findDetail(fs, findings.SPEC002, "embedded metadata.name must be empty or equal metadata.name"); f.Code == "" {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestRendererRefusalIsSPEC003(t *testing.T) {
	text := strings.Replace(mpYAML("api", "shop", okSpec), "metadata: {name: api}", "metadata: {name: api, finalizers: [x.example/keep]}", 1)
	fs := lintText(t, "p.yaml", text, Options{})
	f := find(fs, findings.SPEC003)
	if f.Code == "" || !strings.Contains(f.Observed.Detail, "finalizers") {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestStaticChecksRunOnEmbeddedObjects(t *testing.T) {
	fs := lintText(t, "p.yaml", mpYAML("api", "shop", "endpointSelector: {}\negress: [{toFQDNs: [{matchName: a.example}]}]\n"), Options{})
	f := find(fs, findings.CNP008)
	if f.Observed.Detail != "spec.candidate.spec.egress[0].toFQDNs" || f.Observed.Namespace != "shop" || f.Observed.Name != "api" || f.Line != 1 {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestL7TypesPerCiliumMinor(t *testing.T) {
	kafka := "endpointSelector: {}\ningress:\n- toPorts: [{ports: [{port: '9092', protocol: TCP}], rules: {kafka: [{topic: orders}]}}]\n"
	l7proto := "endpointSelector: {}\ningress:\n- toPorts: [{ports: [{port: '9000', protocol: TCP}], rules: {l7proto: r2d2, l7: [{cmd: READ}]}}]\n"
	cases := []struct {
		spec  string
		minor int
		want  []string
	}{
		{kafka, 20, []string{"CNP-013"}},
		{kafka, 0, []string{"CNP-013"}},
		{kafka, 19, []string{"CNP-014"}},
		{kafka, 18, nil},
		{l7proto, 18, []string{"CNP-014", "CNP-014"}},
		{l7proto, 20, []string{"CNP-013", "CNP-013"}},
	}
	for _, c := range cases {
		fs := lintText(t, "p.yaml", mpYAML("api", "shop", c.spec), Options{CiliumMinor: c.minor})
		var got []string
		for _, code := range codes(fs) {
			if code == "CNP-013" || code == "CNP-014" || code == "SPEC-002" {
				got = append(got, code) // SPEC-003 may come from the renderer (M0.02)
			}
		}
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("minor %d: codes = %v, want %v", c.minor, got, c.want)
		}
	}
}

func TestBareCiliumPolicyIsLinted(t *testing.T) {
	bare := "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: api}\nspec:\n" + indent("endpointSelector: {}\ningress: [{}]\n", "  ")
	fs := lintText(t, "cnp.yaml", bare, Options{})
	if len(fs) != 1 || fs[0].Code != findings.CNP004 || fs[0].Observed.Detail != "spec.ingress[0]" {
		t.Fatalf("findings = %+v", fs)
	}
	other := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n"
	if fs := lintText(t, "cm.yaml", other, Options{}); len(fs) != 0 {
		t.Fatalf("other kinds must be skipped: %v", fs)
	}
}

func TestNonPolicyFilesAreSkipped(t *testing.T) {
	for _, p := range []string{"nomothetes.yaml", "a/kustomization.yaml", ".nomo/ignore.yaml", ".github/workflows/ci.yaml"} {
		if fs := lintText(t, p, "key: [unclosed\n", Options{}); len(fs) != 0 {
			t.Errorf("%s must be skipped: %v", p, fs)
		}
	}
}

func TestAnnotations(t *testing.T) {
	text := strings.Replace(mpYAML("api", "shop", okSpec), "  namespace: shop\n",
		"  namespace: shop\n  annotations:\n    policy.nomothetes.io/accepted: incident 42, approved by on-call\n    policy.nomothetes.io/promotion: '{\"mp\":\"u\"}'\n    policy.nomothetes.io/consents: 'narrowing, deny-l7'\n", 1)
	fs := lintText(t, "p.yaml", text, Options{})
	b := find(fs, findings.BYPASS001)
	if b.Observed.Detail != "incident 42, approved by on-call" || b.Message != "GATE BYPASSED BY ANNOTATION" {
		t.Fatalf("BYPASS-001 = %+v", b)
	}
	var details []string
	for _, f := range fs {
		if f.Code == findings.SPEC002 {
			details = append(details, f.Observed.Detail)
		}
	}
	joined := strings.Join(details, "|")
	if !strings.Contains(joined, "policy.nomothetes.io/promotion") || !strings.Contains(joined, "policy.nomothetes.io/consents") {
		t.Fatalf("SPEC-002 details = %v", details)
	}
	long := strings.Replace(text, "incident 42, approved by on-call", strings.Repeat("x", 2000), 1)
	if d := find(lintText(t, "p.yaml", long, Options{}), findings.BYPASS001).Observed.Detail; len(d) > 1024+len(" (cut)") {
		t.Fatalf("accepted text not capped: %d bytes", len(d))
	}
}

func TestConsentsAnnotationMustBeBound(t *testing.T) {
	h := "sha256:" + strings.Repeat("ab", 32)
	withConsents := func(v string) []findings.Finding {
		text := strings.Replace(mpYAML("api", "shop", okSpec), "  namespace: shop\n",
			"  namespace: shop\n  annotations:\n    policy.nomothetes.io/consents: "+v+"\n", 1)
		return lintText(t, "p.yaml", text, Options{})
	}
	// The bound form, as nomo apply writes it and PR.md prints it. An entry
	// bound to other content is well-formed; lint --changed decides whether
	// it matches the change (T9).
	if fs := withConsents("deny-l7@" + h + ",inconclusive@" + h + ",narrowing@sha256:" + strings.Repeat("0", 64)); len(fs) != 0 {
		t.Fatalf("a bound value is well-formed: %v", fs)
	}
	for v, want := range map[string]string{
		"narrowing":                         "not bound to a spec hash",
		"narrowing@sha256:ABC":              "is not sha256:<64 lowercase hex>",
		"narrowing@" + h + ",,deny-l7@" + h: "empty entry",
		"bogus@" + h:                        `unknown consent "bogus"`,
	} {
		f := find(withConsents(v), findings.SPEC002)
		if !strings.HasPrefix(f.Observed.Detail, "policy.nomothetes.io/consents: ") || !strings.Contains(f.Observed.Detail, want) {
			t.Errorf("%s: SPEC-002 = %+v, want %q", v, f, want)
		}
	}
}

func TestIgnoreHidesNonBlocking(t *testing.T) {
	ign, err := findings.ParseIgnore([]byte("ignore:\n- {code: CNP-004, target: shop/api, reason: visibility, expires: \"2027-01-01\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	text := mpYAML("api", "shop", "endpointSelector: {}\ningress: [{}]\n")
	opts := Options{Ignore: ign, Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	if fs := lintText(t, "p.yaml", text, opts); len(fs) != 0 {
		t.Fatalf("CNP-004 must be ignored: %v", fs)
	}
	opts.Now = time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	if fs := lintText(t, "p.yaml", text, opts); !has(fs, findings.CNP004) {
		t.Fatalf("an expired entry must not hide CNP-004: %v", fs)
	}
}

func TestRepoRelativeResolvesSymlinks(t *testing.T) {
	real := t.TempDir()
	if err := os.MkdirAll(filepath.Join(real, "nomothetes", "dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		root, p, want string
		ok            bool
	}{
		{real, filepath.Join(link, "nomothetes", "dev"), "nomothetes/dev", true},
		{link, filepath.Join(real, "nomothetes", "dev", "a.yaml"), "nomothetes/dev/a.yaml", true},
		{real, real, ".", true},
		// The root itself, reached through the link (a symlinked checkout,
		// or "." with the shell's cwd entered through it).
		{link, link, ".", true},
		{real, link, ".", true},
		{link, real, ".", true},
		{link, filepath.Join(real, "not", "yet", "there.yaml"), "not/yet/there.yaml", true},
		{real, filepath.Dir(real), "", false},
	}
	for _, c := range cases {
		got, ok := RepoRelative(c.root, c.p)
		if got != c.want || ok != c.ok {
			t.Errorf("RepoRelative(%s, %s) = %q, %v; want %q, %v", c.root, c.p, got, ok, c.want, c.ok)
		}
	}
	// nomo lint . run from a cwd entered through the link: the logical $PWD
	// is the link, the root (git rev-parse --show-toplevel) is physical.
	t.Chdir(link)
	if got, ok := RepoRelative(real, "."); got != "." || !ok {
		t.Errorf(`RepoRelative(%s, ".") with cwd %s = %q, %v; want ".", true`, real, link, got, ok)
	}
}

// TestDuplicatePolicyInOneFile: kubectl applies the last of two documents for
// one policy, but Argo CD and Flux refuse a duplicate resource, and a reviewer
// reads the first one in the diff. Every document after the first whose kind,
// namespace and name repeat one already seen in the same file is SPEC-001.
func TestDuplicatePolicyInOneFile(t *testing.T) {
	narrowed := mpYAML("api", "shop", okSpec)
	unchanged := mpYAML("api", "shop", okSpec+"- fromEndpoints: [{matchLabels: {app: batch}}]\n")
	other := mpYAML("web", "shop", okSpec)
	text := narrowed + "---\n" + other + "---\n" + unchanged + "---\n" + narrowed
	docs := manifest.Parse("p.yaml", []byte(text))
	fs := lintText(t, "p.yaml", text, Options{})
	var dups []findings.Finding
	for _, f := range fs {
		if f.Code == findings.SPEC001 {
			dups = append(dups, f)
		}
	}
	if len(dups) != 2 {
		t.Fatalf("want SPEC-001 for documents 2 and 3: %+v", fs)
	}
	for i, d := range []manifest.Document{docs[2], docs[3]} {
		f := dups[i]
		if f.Line != d.Line || f.Observed.File != "p.yaml" || f.Observed.Kind != "ManagedPolicy" || f.Observed.Namespace != "shop" || f.Observed.Name != "api" ||
			!strings.Contains(f.Observed.Detail, "same kind, namespace and name as document 0") {
			t.Errorf("duplicate %d: %+v", i, f)
		}
	}
	// The same policy in two files, or in another namespace, is no duplicate here.
	two := append(manifest.Parse("a.yaml", []byte(narrowed)), manifest.Parse("b.yaml", []byte(narrowed))...)
	if fs, err := Documents(two, Options{}); err != nil || has(fs, findings.SPEC001) {
		t.Fatalf("two files: %v, %v", fs, err)
	}
	if fs := lintText(t, "p.yaml", narrowed+"---\n"+mpYAML("api", "other", okSpec), Options{}); has(fs, findings.SPEC001) {
		t.Fatalf("another namespace: %v", fs)
	}
}

// TestNamelessEmbeddedObject: the API server checks an embedded object with
// the embedded-resource rules, which do not require a name, and render gives
// the child the owner's name. A nameless embedded CNP is no SPEC-002.
func TestNamelessEmbeddedObject(t *testing.T) {
	for name, text := range map[string]string{
		"namespace only": strings.Replace(mpYAML("api", "shop", okSpec), "metadata: {name: api}", "metadata: {namespace: shop}", 1),
		"no metadata":    strings.Replace(mpYAML("api", "shop", okSpec), "    metadata: {name: api}\n", "", 1),
	} {
		if fs := lintText(t, "p.yaml", text, Options{}); len(fs) != 0 {
			t.Errorf("%s: findings = %+v", name, fs)
		}
	}
}
