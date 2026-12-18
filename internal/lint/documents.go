package lint

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/bundles"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// skippedNames are YAML files in a GitOps repository that are not policies.
var skippedNames = []string{workspace.FileName, "kustomization.yaml", "kustomization.yml"}

// skippedDirs are directory names whose YAML files are never policies.
var skippedDirs = []string{".nomo", ".github"}

// Documents lints parsed documents. It returns findings, already filtered
// through Options.Ignore; the error is for internal failures only.
func Documents(docs []manifest.Document, opts Options) ([]findings.Finding, error) {
	out := []findings.Finding{}
	seen := map[string]manifest.Document{}
	for _, d := range docs {
		out = append(out, lintDocument(d, opts)...)
		out = append(out, duplicateFindings(d, opts, seen)...)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	kept, _ := opts.Ignore.Apply(out, now)
	if kept == nil {
		kept = []findings.Finding{}
	}
	findings.Sort(kept)
	return kept, nil
}

// Paths reads files and directories with manifest.ReadPaths and lints them.
func Paths(paths []string, opts Options) ([]findings.Finding, error) {
	docs, err := manifest.ReadPaths(paths)
	if err != nil {
		return nil, err
	}
	return Documents(docs, opts)
}

// skipPath reports whether a repository-relative path is never a policy file.
func skipPath(rel string) bool {
	if slices.Contains(skippedNames, path.Base(rel)) {
		return true
	}
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		if slices.Contains(skippedDirs, seg) {
			return true
		}
	}
	return false
}

// relPath returns p relative to root with forward slashes. When root is ""
// or p is outside root, it returns p cleaned.
func relPath(p, root string) string {
	if root != "" {
		if rel, ok := RepoRelative(root, p); ok {
			return rel
		}
	}
	return filepath.ToSlash(filepath.Clean(p))
}

// RepoRelative returns p relative to root, with forward slashes. Symlinks in
// root and in p's directory are resolved first (the longest part that
// exists), so a path under /var and a root under /private/var (macOS) agree.
// p's last element is kept, so a linked file keeps its own name. The one
// exception is a p that resolves to the root itself (a symlinked checkout,
// or "." with the cwd entered through the link): that is ".". ok is false
// when p is outside root.
func RepoRelative(root, p string) (rel string, ok bool) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	absP, err := filepath.Abs(p)
	if err != nil {
		return "", false
	}
	absRoot = resolveExisting(absRoot)
	if r, err := filepath.EvalSymlinks(absP); err == nil && r == absRoot {
		return ".", true
	}
	absP = filepath.Join(resolveExisting(filepath.Dir(absP)), filepath.Base(absP))
	r, err := filepath.Rel(absRoot, absP)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(r), true
}

// resolveExisting resolves symlinks in the longest existing prefix of the
// absolute path p and appends the rest unchanged.
func resolveExisting(p string) string {
	rest := ""
	for cur := p; ; {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func lintDocument(d manifest.Document, opts Options) []findings.Finding {
	rel := relPath(d.Path, opts.RepoRoot)
	if skipPath(rel) {
		return nil
	}
	obs := findings.Observed{File: rel}
	if d.Policy != nil {
		obs.Kind, obs.Namespace, obs.Name = d.Policy.PolicyKind(), d.Policy.GetNamespace(), d.Policy.GetName()
	} else if d.Object != nil {
		obs.Kind, obs.Namespace, obs.Name = d.Object.GetKind(), d.Object.GetNamespace(), d.Object.GetName()
	}
	f := func(code findings.Code, detail string) findings.Finding {
		o := obs
		o.Detail = detail
		fd := findings.New(code, o)
		fd.Line = d.Line
		return fd
	}
	switch {
	case d.Err != nil:
		return []findings.Finding{f(findings.SPEC001, d.Err.Error())}
	case d.Policy != nil:
		return lintPolicy(rel, d, opts, f)
	case d.Object != nil && isCilium(d.Object.GetAPIVersion(), d.Object.GetKind()):
		out := schemaFindings(d.Object.GetAPIVersion(), d.Object.GetKind(), d.Object.Object, "", false, opts.CiliumMinor, f)
		return append(out, ciliumFindings(d.Object.Object, "", opts.CiliumMinor, f)...)
	}
	return nil // not a policy kind lint knows
}

// duplicateFindings reports SPEC-001 for a policy document whose identity
// (identity(): kind, namespace and name) repeats one already seen in the same
// file. kubectl applies only the last of them, but Argo CD and Flux refuse a
// duplicate resource, and a reviewer reads the first one in the diff, which
// lint would otherwise never mention. seen maps file and identity to the
// first document.
func duplicateFindings(d manifest.Document, opts Options, seen map[string]manifest.Document) []findings.Finding {
	rel := relPath(d.Path, opts.RepoRoot)
	if d.Policy == nil || skipPath(rel) {
		return nil
	}
	key := d.Path + "\x00" + identity(opts.Workspace, rel, d.Policy)
	first, ok := seen[key]
	if !ok {
		seen[key] = d
		return nil
	}
	fd := findings.New(findings.SPEC001, findings.Observed{
		File: rel, Kind: d.Policy.PolicyKind(), Namespace: d.Policy.GetNamespace(), Name: d.Policy.GetName(),
		Detail: fmt.Sprintf("document %d: same kind, namespace and name as document %d at line %d; kubectl applies only the last one, and Argo CD and Flux refuse a duplicate resource", d.Index, first.Index, first.Line),
	})
	fd.Line = d.Line
	return []findings.Finding{fd}
}

func lintPolicy(rel string, d manifest.Document, opts Options, f emit) []findings.Finding {
	p := d.Policy
	out := schemaFindings(v1alpha1.GroupVersion.String(), p.PolicyKind(), d.Object.Object, "", false, 0, f)
	schemaOK := len(out) == 0
	spec, _ := d.Object.Object["spec"].(map[string]any)
	for _, role := range []string{"resource", "candidate"} {
		emb, ok := spec[role].(map[string]any)
		if !ok {
			continue
		}
		apiVersion, _ := emb["apiVersion"].(string)
		kind, _ := emb["kind"].(string)
		if !isCilium(apiVersion, kind) {
			continue // our CRD's CEL rules already reject other kinds
		}
		// The API server checks an embedded object with the embedded-resource
		// rules, which allow an empty name (render names the child after its
		// owner), not with the rules of a standalone create.
		embFs := schemaFindings(apiVersion, kind, emb, "spec."+role, true, opts.CiliumMinor, f)
		schemaOK = schemaOK && len(embFs) == 0
		out = append(out, embFs...)
		out = append(out, ciliumFindings(emb, "spec."+role, opts.CiliumMinor, f)...)
	}
	if schemaOK {
		owner := render.OwnerOf(p)
		if !p.ClusterScoped() && owner.Namespace == "" {
			// The file leaves the namespace to the applier (kubectl -n, Flux
			// targetNamespace). Render it in the namespace its embedded
			// objects name, or "default".
			owner.Namespace = embeddedNamespace(p, "default")
		}
		if _, err := render.Render(owner, p.PolicySpec(), render.Options{CiliumMinor: opts.CiliumMinor}); err != nil {
			out = append(out, f(findings.SPEC003, err.Error()))
		}
	}
	out = append(out, annotationFindings(p, f)...)
	if opts.Workspace != nil {
		out = append(out, layoutFindings(rel, p, opts.Workspace, f)...)
	}
	return out
}

// embeddedNamespace returns the metadata.namespace of spec.resource, else of
// spec.candidate, or fallback when neither sets one.
func embeddedNamespace(p v1alpha1.PolicyObject, fallback string) string {
	for _, raw := range []*runtime.RawExtension{p.PolicySpec().Resource, p.PolicySpec().Candidate} {
		if raw == nil {
			continue
		}
		var obj struct {
			Metadata struct {
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if json.Unmarshal(raw.Raw, &obj) == nil && obj.Metadata.Namespace != "" {
			return obj.Metadata.Namespace
		}
	}
	return fallback
}

// isCilium reports whether apiVersion and kind name a CNP or CCNP.
func isCilium(apiVersion, kind string) bool {
	return apiVersion == "cilium.io/v2" && (kind == "CiliumNetworkPolicy" || kind == "CiliumClusterwideNetworkPolicy")
}

// schemaFindings validates obj against its embedded bundle (SPEC-002), as an
// object embedded in a ManagedPolicy (Schema.ValidateEmbedded) when embedded
// is true. On Cilium 1.20 and later, removed L7 rule types are left to CNP-013.
func schemaFindings(apiVersion, kind string, obj map[string]any, prefix string, embedded bool, minor int, f emit) []findings.Finding {
	if minor == 0 {
		minor = bundles.NewestCiliumMinor
	}
	s, err := bundles.For(apiVersion, kind, minor)
	if err != nil {
		return []findings.Finding{f(findings.SPEC002, join(prefix, "")+err.Error())}
	}
	if isCilium(apiVersion, kind) && minor >= 20 {
		obj = withoutRemovedL7(obj)
	}
	validate := s.Validate
	if embedded {
		validate = s.ValidateEmbedded
	}
	var out []findings.Finding
	for _, v := range validate(obj) {
		out = append(out, f(findings.SPEC002, join(prefix, v.Path)+v.Detail))
	}
	return out
}

// join formats "prefix.path: " for a finding detail.
func join(prefix, p string) string {
	switch {
	case prefix == "" && p == "":
		return ""
	case prefix == "":
		return p + ": "
	case p == "":
		return prefix + ": "
	}
	return prefix + "." + p + ": "
}

// annotationFindings reports BYPASS-001 and malformed Nomothetes annotations.
func annotationFindings(p v1alpha1.PolicyObject, f emit) []findings.Finding {
	var out []findings.Finding
	ann := p.GetAnnotations()
	if text, ok := ann[v1alpha1.AnnotationAccepted]; ok {
		out = append(out, f(findings.BYPASS001, capText(text, v1alpha1.MaxAcceptedLength)))
	}
	if v, ok := ann[v1alpha1.AnnotationPromotion]; ok {
		if _, err := v1alpha1.ParsePromotionRecord(v); err != nil {
			out = append(out, f(findings.SPEC002, err.Error()))
		}
	}
	if v, ok := ann[v1alpha1.AnnotationAdopt]; ok {
		if _, err := v1alpha1.ParseAdoptRef(v); err != nil {
			out = append(out, f(findings.SPEC002, err.Error()))
		}
	}
	if v, ok := ann[v1alpha1.AnnotationConsents]; ok {
		// Entries are <consent>@sha256:<hex>, bound to the spec they approve
		// (M0.01-T13). The parser rejects whitespace, unknown consents,
		// malformed hashes and the old unbound list.
		if _, err := findings.ParseConsentAnnotation(v); err != nil {
			out = append(out, f(findings.SPEC002, v1alpha1.AnnotationConsents+": "+err.Error()))
		}
	}
	return out
}

// capText cuts s to at most n bytes on a rune boundary.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " (cut)"
}
