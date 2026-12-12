package lint

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

const repoWS = `clusters:
- {name: dev-us, context: kind-nomo, class: dev, delivery: direct, clusterUID: u1}
- {name: prod-eu, context: prod-eu, class: prod, delivery: gitops, clusterUID: u2}
gates:
  bypassApprovers: ["@org/platform"]
`

const mpPath = "nomothetes/dev-us/shop/ciliumnetworkpolicy-api.yaml"

func (r *repo) changed(base string) *ChangedResult {
	r.t.Helper()
	res, err := Changed(context.Background(), ChangedOptions{Options: Options{RepoRoot: r.dir}, Base: base})
	if err != nil {
		r.t.Fatalf("Changed: %v", err)
	}
	return res
}

// resourceMP is a ManagedPolicy holding spec as resource (and optionally candidate).
func resourceMP(resourceSpec, candidateSpec, annotations string) string {
	s := "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata:\n  name: api\n  namespace: shop\n"
	if annotations != "" {
		s += "  annotations:\n" + indent(annotations, "    ")
	}
	s += "spec:\n"
	if resourceSpec != "" {
		s += "  resource:\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n    spec:\n" + indent(resourceSpec, "      ")
	}
	if candidateSpec != "" {
		s += "  candidate:\n    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n    spec:\n" + indent(candidateSpec, "      ")
	}
	return s
}

const widerSpec = okSpec + `- fromEndpoints: [{matchLabels: {app: batch}}]
  toPorts: [{ports: [{port: "9090", protocol: TCP}]}]
`

func labelsOf(res *ChangedResult) [][]classify.Label {
	var out [][]classify.Label
	for _, c := range res.Changes {
		out = append(out, c.Labels)
	}
	return out
}

func TestChangedPromotionNeedsMeasuredEvidence(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP("", okSpec, ""))
	r.commit("candidate")
	r.write(mpPath, resourceMP(okSpec, "", ""))

	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.FirstPolicy}) {
		t.Fatalf("changes = %+v", labelsOf(res))
	}
	if c := res.Changes[0]; c.Path != mpPath || c.Base == nil || c.New == nil {
		t.Fatalf("change = %+v", c)
	}
	f := find(res.Findings, findings.CLS001)
	if f.Code == "" || f.Consented || !strings.Contains(f.Observed.Detail, "FirstPolicy: no promotion record") || f.Observed.File != mpPath {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatal("an unverified measured-evidence label must fail lint")
	}
}

func TestChangedWidenOnlyPasses(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("enforce")
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.WidenOnly}) {
		t.Fatalf("changes = %+v", labelsOf(res))
	}
	if len(res.Findings) != 0 {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

// specHash is render.DesiredSpecHash of the one policy in text.
func specHash(t *testing.T, text string) string {
	t.Helper()
	docs := manifest.Parse("p.yaml", []byte(text))
	if len(docs) != 1 || docs[0].Policy == nil {
		t.Fatalf("want one policy: %+v", docs)
	}
	h, err := render.DesiredSpecHash(docs[0].Policy.PolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// consentsLine is the annotation line that binds cs to the spec of text, as
// PR.md prints it and a human adds it.
func consentsLine(t *testing.T, text string, cs ...findings.Consent) string {
	t.Helper()
	b, err := findings.BindConsents(cs, specHash(t, text))
	if err != nil {
		t.Fatal(err)
	}
	return v1alpha1.AnnotationConsents + ": " + findings.FormatConsentAnnotation(b)
}

func TestChangedNarrowingAndConsentAnnotation(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	narrowed := resourceMP(okSpec, "", "")
	r.write(mpPath, narrowed)
	f := find(r.changed("main").Findings, findings.CLS002)
	want := "; to consent, a human adds the line " + consentsLine(t, narrowed, findings.ConsentNarrowing)
	if f.Code == "" || f.Consented || !strings.HasSuffix(f.Observed.Detail, want) {
		t.Fatalf("CLS-002 = %+v, want a detail ending in %q", f, want)
	}
	r.write(mpPath, resourceMP(okSpec, "", consentsLine(t, narrowed, findings.ConsentNarrowing, findings.ConsentUnshadowed)+"\n"))
	f = find(r.changed("main").Findings, findings.CLS002)
	if !f.Consented || strings.Contains(f.Observed.Detail, "to consent") {
		t.Fatalf("an entry bound to this spec must clear CLS-002: %+v", f)
	}
	// The unbound list of earlier drafts is malformed and clears nothing.
	r.write(mpPath, resourceMP(okSpec, "", "policy.nomothetes.io/consents: narrowing\n"))
	res := r.changed("main")
	if find(res.Findings, findings.CLS002).Consented || !strings.Contains(find(res.Findings, findings.SPEC002).Observed.Detail, "not bound to a spec hash") {
		t.Fatalf("an unbound consent must be SPEC-002 and clear nothing: %+v", res.Findings)
	}
}

// denySpec adds a deny rule to okSpec. Changing a deny rule is DenyOrL7 (CLS-003).
const denySpec = okSpec + "ingressDeny: [{fromEntities: [world]}]\n"

func TestChangedKeptConsentDoesNotApproveALaterChange(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	// A first pull request narrows the policy and adds a deny rule. The human
	// adds the line bound to that spec, and the pull request merges.
	approved := resourceMP(denySpec, "", "")
	kept := consentsLine(t, approved, findings.ConsentDenyL7, findings.ConsentNarrowing) + "\n"
	r.write(mpPath, resourceMP(denySpec, "", kept))
	res := r.changed("main")
	if !find(res.Findings, findings.CLS002).Consented || !find(res.Findings, findings.CLS003).Consented {
		t.Fatalf("the bound line must clear CLS-002 and CLS-003: %+v", res.Findings)
	}
	r.commit("narrow and deny, with consents")
	// A later pull request narrows again and changes the deny rule, keeping
	// the line. The line names the approved content, not this change.
	later := strings.Replace(strings.Replace(denySpec, `"8080"`, `"8081"`, 1), "[world]", "[cluster]", 1)
	r.write(mpPath, resourceMP(later, "", kept))
	res = r.changed("main")
	for _, code := range []findings.Code{findings.CLS002, findings.CLS003} {
		f := find(res.Findings, code)
		if f.Code == "" || f.Consented || !strings.Contains(f.Observed.Detail, "entry approves other content") {
			t.Errorf("a kept entry must not clear %s: %+v", code, f)
		}
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatalf("the later change must block: %+v", res.Findings)
	}
}

func TestChangedUnshadowedConsentNeverClearsCLS001(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	first := resourceMP(okSpec, "", "")
	r.write(mpPath, resourceMP(okSpec, "", consentsLine(t, first, findings.ConsentUnshadowed)+"\n"))
	res := r.changed("main")
	if f := find(res.Findings, findings.CLS001); f.Code == "" || f.Consented || has(res.Findings, findings.SPEC002) {
		t.Fatalf("a bound unshadowed entry must not clear CLS-001: %+v", res.Findings)
	}
}

func TestChangedRemovalAndRevert(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("v1")
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("v2")
	r.write(mpPath, resourceMP(okSpec, "", ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.Revert}) {
		t.Fatalf("revert changes = %+v", labelsOf(res))
	}
	if f := find(res.Findings, findings.REV001); f.Code == "" || findings.ExitCode(res.Findings, findings.FailOnBlocking) != 0 {
		t.Fatalf("revert findings = %+v", res.Findings)
	}
	if err := os.Remove(filepath.Join(r.dir, mpPath)); err != nil {
		t.Fatal(err)
	}
	res = r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.Removal}) || res.Changes[0].New != nil {
		t.Fatalf("removal changes = %+v", res.Changes)
	}
}

func TestChangedCandidateNextToResource(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("enforce")
	r.write(mpPath, resourceMP(okSpec, widerSpec, ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || len(res.Changes[0].Labels) != 0 || !has(res.Findings, findings.CNP010) {
		t.Fatalf("changes = %+v findings = %+v", labelsOf(res), res.Findings)
	}
}

func TestChangedWorkspaceFromBaseAndCFG001(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	// The PR adds a cluster and a policy for it in the same change.
	r.write("nomothetes.yaml", repoWS+"- {name: new-eu, context: new-eu, class: dev, delivery: direct, clusterUID: u3}\n")
	r.write("nomothetes/new-eu/shop/ciliumnetworkpolicy-api.yaml", resourceMP("", okSpec, ""))
	res := r.changed("main")
	if !has(res.Findings, findings.CFG001) {
		t.Fatalf("CFG-001 missing: %+v", res.Findings)
	}
	if f := find(res.Findings, findings.LAYOUT001); !strings.Contains(f.Observed.Detail, `cluster "new-eu" is not in the workspace`) {
		t.Fatalf("the base workspace must be used: %+v", res.Findings)
	}
}

func TestChangedIgnoreFromBaseOnly(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	r.write(".nomo/ignore.yaml", "ignore:\n- {code: CNP-004, target: shop/api, reason: r, expires: \"2099-01-01\"}\n")
	r.write(mpPath, resourceMP("", "endpointSelector: {}\ningress: [{}]\n", ""))
	if res := r.changed("main"); !has(res.Findings, findings.CNP004) {
		t.Fatalf("an ignore entry added by the change itself must not apply: %+v", res.Findings)
	}
}

func TestChangedParseErrorsOnlyInsideLayout(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	r.write("nomothetes/dev-us/shop/broken.yaml", "key: [unclosed\n")
	r.write("docs/notes.yaml", "key: [unclosed\n")
	res := r.changed("main")
	var files []string
	for _, f := range res.Findings {
		if f.Code == findings.SPEC001 {
			files = append(files, f.Observed.File)
		}
	}
	if !slices.Equal(files, []string{"nomothetes/dev-us/shop/broken.yaml"}) {
		t.Fatalf("SPEC-001 files = %v", files)
	}
}

func TestChangedRefusesSymlinks(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.commit("workspace")
	secret := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(secret, []byte("token: secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(r.dir, "nomothetes", "dev-us", "shop", "ciliumnetworkpolicy-api.yaml")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	res := r.changed("main")
	f := find(res.Findings, findings.SPEC001)
	if f.Code == "" || !strings.Contains(f.Observed.Detail, "symlinks are never followed") {
		t.Fatalf("findings = %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if strings.Contains(f.Observed.Detail, "secret-value") {
			t.Fatal("the link target must never be read")
		}
	}
}

// TestChangedRefusesSymlinkedDirectories: a changed file under a directory
// that is a symlink is SPEC-001, never read through the link. Here git lists
// the narrowed file from the index (a skip-worktree entry), and the link
// leads to a copy of the base version, which would hide the narrowing.
func TestChangedRefusesSymlinkedDirectories(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	r.write(mpPath, resourceMP(denySpec, "", ""))
	r.git("add", mpPath)
	r.git("update-index", "--skip-worktree", mpPath)
	elsewhere := t.TempDir()
	if err := os.WriteFile(filepath.Join(elsewhere, path.Base(mpPath)), []byte(resourceMP(widerSpec, "", "")), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(r.dir, filepath.FromSlash(path.Dir(mpPath)))
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, dir); err != nil {
		t.Fatal(err)
	}
	res := r.changed("main")
	if f := find(res.Findings, findings.SPEC001); f.Observed.File != mpPath || !strings.Contains(f.Observed.Detail, "symlinks are never followed") {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatalf("a file under a symlinked directory must fail lint: %+v", res.Findings)
	}
}

func TestChangedPerClusterCopiesStayApart(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("dev")
	// The dev-us copy leaves in the same change, so both sides are read and
	// only identity keeps the two clusters apart.
	if err := os.Remove(filepath.Join(r.dir, mpPath)); err != nil {
		t.Fatal(err)
	}
	const prodPath = "nomothetes/prod-eu/shop/ciliumnetworkpolicy-api.yaml"
	r.write(prodPath, resourceMP("", okSpec, ""))
	res := r.changed("main")
	if len(res.Changes) != 2 {
		t.Fatalf("want the dev-us removal and the prod-eu addition apart: %+v", res.Changes)
	}
	if c := res.Changes[0]; c.Path != mpPath || c.Base == nil || c.New != nil || !slices.Equal(c.Labels, []classify.Label{classify.Removal}) {
		t.Fatalf("the dev-us copy is removed: %+v", c)
	}
	if c := res.Changes[1]; c.Path != prodPath || c.Base != nil || c.New == nil || len(c.Labels) != 0 {
		t.Fatalf("the prod copy is a new candidate-only policy: %+v", c)
	}
	// Moving the enforced policy to prod is a first policy there, never an
	// unchanged spec.
	r.write(prodPath, resourceMP(okSpec, "", ""))
	res = r.changed("main")
	if len(res.Changes) != 2 || !slices.Equal(res.Changes[1].Labels, []classify.Label{classify.FirstPolicy}) || find(res.Findings, findings.CLS001).Observed.File != prodPath {
		t.Fatalf("the enforced prod copy needs measured evidence: changes = %+v findings = %+v", labelsOf(res), res.Findings)
	}
}

// widestSpec widens widerSpec once more.
const widestSpec = widerSpec + `- fromEndpoints: [{matchLabels: {app: cron}}]
  toPorts: [{ports: [{port: "9091", protocol: TCP}]}]
`

// A merged branch's intermediate commits were never states of the base
// branch, so a change back to one of them is not a Revert.
func TestChangedRevertReadsOnlyBaseBranchStates(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	r.git("switch", "-q", "-c", "feature")
	r.write(mpPath, resourceMP(denySpec, "", ""))
	r.commit("draft: narrow and deny")
	r.write(mpPath, resourceMP(widestSpec, "", ""))
	r.commit("final: widen")
	r.git("switch", "-q", "main")
	r.git("merge", "-q", "--no-ff", "-m", "merge feature", "feature")
	r.write(mpPath, resourceMP(denySpec, "", ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.DenyOrL7, classify.Narrowing}) {
		t.Fatalf("changes = %+v", labelsOf(res))
	}
	if !has(res.Findings, findings.CLS002) || !has(res.Findings, findings.CLS003) || has(res.Findings, findings.REV001) {
		t.Fatalf("findings = %+v", res.Findings)
	}
}

// bigJSON is one JSON document larger than manifest.MaxFileBytes.
func bigJSON() string {
	return `{"data": "` + strings.Repeat("x", manifest.MaxFileBytes) + `"}`
}

// A large file outside the layout is skipped on the base side too, as on the
// working-tree side, so it never stops the run.
func TestChangedLargeFileOutsideLayout(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write("dashboards/big.json", bigJSON())
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("enforce")
	r.write("dashboards/big.json", bigJSON()+"\n")
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	for _, step := range []string{"modified", "deleted"} {
		if step == "deleted" {
			if err := os.Remove(filepath.Join(r.dir, "dashboards", "big.json")); err != nil {
				t.Fatal(err)
			}
		}
		res := r.changed("main")
		if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.WidenOnly}) || len(res.Findings) != 0 {
			t.Fatalf("%s: changes = %+v findings = %+v", step, labelsOf(res), res.Findings)
		}
	}
}

// A version in the file's history that is too large to read is left out of
// Revert detection; it never stops the run.
func TestChangedLargeVersionInHistory(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, bigJSON())
	r.commit("too large")
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("v1")
	r.write(mpPath, resourceMP(okSpec, "", ""))
	r.commit("v2")
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	res := r.changed("main")
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.Revert}) {
		t.Fatalf("the readable versions still count: %+v", labelsOf(res))
	}
}

// git diff names paths from the top level, so a root below it would find every
// changed file missing and pass a narrowing as a removal. Changed refuses it.
func TestChangedNeedsTheTopLevel(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	r.write(mpPath, resourceMP(denySpec, "", ""))
	sub := filepath.Join(r.dir, "nomothetes")
	if _, err := Changed(context.Background(), ChangedOptions{Options: Options{RepoRoot: sub}, Base: "main"}); err == nil || !strings.Contains(err.Error(), "is not the top level of its Git repository") {
		t.Fatalf("a subdirectory root = %v, want an error", err)
	}
	t.Chdir(sub)
	if _, err := Changed(context.Background(), ChangedOptions{Base: "main"}); err == nil || !strings.Contains(err.Error(), "is not the top level of its Git repository") {
		t.Fatalf("the default root in a subdirectory = %v, want an error", err)
	}
	// The top level reached through a symlink is still the top level.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(r.dir, link); err != nil {
		t.Fatal(err)
	}
	res, err := Changed(context.Background(), ChangedOptions{Options: Options{RepoRoot: link}, Base: "main"})
	if err != nil {
		t.Fatalf("a symlinked top level: %v", err)
	}
	if len(res.Changes) != 1 || !slices.Equal(res.Changes[0].Labels, []classify.Label{classify.DenyOrL7, classify.Narrowing}) {
		t.Fatalf("changes = %+v", labelsOf(res))
	}
}

// A path git lists as changed that the working tree lacks (here a
// skip-worktree entry) is SPEC-001 under the layout, never a silent removal.
func TestChangedMissingWorkingFileFailsClosed(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	r.write(mpPath, resourceMP(widerSpec, "", ""))
	r.commit("enforce")
	r.write(mpPath, resourceMP(denySpec, "", ""))
	r.git("add", mpPath)
	r.git("update-index", "--skip-worktree", mpPath)
	if err := os.Remove(filepath.Join(r.dir, mpPath)); err != nil {
		t.Fatal(err)
	}
	res := r.changed("main")
	if f := find(res.Findings, findings.SPEC001); f.Observed.File != mpPath || !strings.Contains(f.Observed.Detail, "missing from the working tree") {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatalf("a missing working-tree file must fail lint: %+v", res.Findings)
	}
}

func TestLayoutPrefix(t *testing.T) {
	for layout, want := range map[string]string{
		"nomothetes/{cluster}/{namespace}/{kind}-{name}.yaml":    "nomothetes/",
		"gitops/policy/{cluster}/{namespace}/{kind}-{name}.yaml": "gitops/policy/",
		"{cluster}/{namespace}/{kind}-{name}.yaml":               "",
	} {
		if got := layoutPrefix(&workspace.Workspace{Layout: layout}); got != want {
			t.Errorf("layoutPrefix(%s) = %q, want %q", layout, got, want)
		}
	}
	if layoutPrefix(nil) != "" {
		t.Fatal("no workspace means every path")
	}
}

// TestChangedDuplicateDocumentIsSPEC001: the head file holds two documents for
// ManagedPolicy shop/api, first a narrowing, then the base content unchanged.
// kubectl applies the last one, so the change looks unchanged, but a reviewer
// sees the narrowing in the diff. The repeat is SPEC-001 and blocks.
func TestChangedDuplicateDocumentIsSPEC001(t *testing.T) {
	r := newRepo(t)
	r.write("nomothetes.yaml", repoWS)
	baseText := resourceMP(widerSpec, "", "")
	r.write(mpPath, baseText)
	r.commit("enforce")
	head := resourceMP(okSpec, "", "") + "---\n" + baseText
	r.write(mpPath, head)
	res := r.changed("main")
	docs := manifest.Parse(mpPath, []byte(head))
	f := find(res.Findings, findings.SPEC001)
	if f.Code == "" || f.Observed.File != mpPath || f.Line != docs[1].Line || f.Observed.Namespace != "shop" || f.Observed.Name != "api" {
		t.Fatalf("findings = %+v", res.Findings)
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatal("a duplicate document must fail lint --changed")
	}
}
