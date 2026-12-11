package lint

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/canon"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// HistoryLimit caps how many base-branch commits Revert detection reads per file.
const HistoryLimit = 100

// located is one MP or CMP document and where it came from.
type located struct {
	path string
	doc  manifest.Document
}

// Changed lints every MP or CMP document changed between Base and the working
// tree, labels each change with classify, and reports CLS-*, REV-001,
// BYPASS-001, CFG-001 and LAYOUT-001 findings. It runs git in RepoRoot, which
// must be the top level of the Git working tree.
func Changed(ctx context.Context, opts ChangedOptions) (*ChangedResult, error) {
	root := opts.RepoRoot
	if root == "" {
		root = "."
	}
	// git diff and rev:path name paths from the top level, and the working-tree
	// reads join them onto root. Below the top level every changed file would
	// look missing, and a narrowing would pass as a removal.
	sub, err := git(ctx, root, nil, "rev-parse", "--show-prefix")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(sub)) != "" {
		return nil, fmt.Errorf("%q is not the top level of its Git repository", root)
	}
	base, err := ReadBase(ctx, root, opts.Base)
	if err != nil {
		return nil, err
	}
	files, err := changedFiles(ctx, root, base.Rev)
	if err != nil {
		return nil, err
	}
	lintOpts := opts.Options
	lintOpts.Workspace, lintOpts.Ignore, lintOpts.RepoRoot = base.Workspace, nil, root
	prefix := layoutPrefix(base.Workspace)

	// A base file under the layout that cannot be read stops the run. Outside
	// the layout a read problem never counts, as on the working-tree side.
	var basePaths, outsideSpecs, outsidePaths []string
	for _, fc := range files {
		switch {
		case fc.Status == 'A' || !policyFile(fc.Path):
		case strings.HasPrefix(fc.Path, prefix):
			basePaths = append(basePaths, fc.Path)
		default:
			outsidePaths = append(outsidePaths, fc.Path)
			outsideSpecs = append(outsideSpecs, base.Rev+":"+fc.Path)
		}
	}
	baseData, err := readRevFiles(ctx, root, base.Rev, basePaths)
	if err != nil {
		return nil, err
	}
	outsideBlobs, err := catFileEach(ctx, root, outsideSpecs)
	if err != nil {
		return nil, err
	}
	for i, b := range outsideBlobs {
		if b != nil {
			baseData[outsidePaths[i]] = b
		}
	}

	out := []findings.Finding{}
	var headDocs []manifest.Document
	baseObjs, headObjs := map[string]located{}, map[string]located{}
	for _, fc := range files {
		if fc.Path == workspace.FileName || fc.Path == findings.IgnorePath {
			out = append(out, findings.New(findings.CFG001, findings.Observed{File: fc.Path}))
			continue
		}
		if !policyFile(fc.Path) {
			continue
		}
		inLayout := strings.HasPrefix(fc.Path, prefix)
		if fc.Status != 'D' {
			data, exists, err := readWorkingFile(filepath.Join(root, filepath.FromSlash(fc.Path)))
			switch {
			case err != nil && inLayout:
				out = append(out, findings.New(findings.SPEC001, findings.Observed{File: fc.Path, Detail: err.Error()}))
			case err == nil && exists:
				for _, d := range manifest.Parse(filepath.Join(root, filepath.FromSlash(fc.Path)), data) {
					if inLayout || d.Policy != nil {
						headDocs = append(headDocs, d)
					}
					if d.Policy != nil {
						headObjs[identity(base.Workspace, fc.Path, d.Policy)] = located{fc.Path, d}
					}
				}
			case err == nil && inLayout:
				// git says the file is there (a skip-worktree or sparse entry,
				// or one removed during the run). Read as a removal, its
				// change would pass with only REV-001.
				out = append(out, findings.New(findings.SPEC001, findings.Observed{File: fc.Path, Detail: "listed as changed but missing from the working tree"}))
			}
		}
		if data, ok := baseData[fc.Path]; ok {
			for _, d := range manifest.Parse(fc.Path, data) {
				if d.Policy != nil {
					baseObjs[identity(base.Workspace, fc.Path, d.Policy)] = located{fc.Path, d}
				}
			}
		}
	}

	docFindings, err := Documents(headDocs, lintOpts)
	if err != nil {
		return nil, err
	}
	out = append(out, docFindings...)

	keys := make([]string, 0, len(baseObjs)+len(headObjs))
	for k := range baseObjs {
		keys = append(keys, k)
	}
	for k := range headObjs {
		if _, ok := baseObjs[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	var changes []Change
	for _, k := range keys {
		b, hasBase := baseObjs[k]
		h, hasHead := headObjs[k]
		if hasBase && hasHead && sameSpec(b.doc.Policy, h.doc.Policy) {
			continue
		}
		in := classify.Input{}
		c := Change{}
		if hasBase {
			in.Old, c.Base, c.Path, c.Index = b.doc.Policy.PolicySpec(), b.doc.Policy, b.path, b.doc.Index
		}
		if hasHead {
			in.New, c.New, c.Path, c.Index = h.doc.Policy.PolicySpec(), h.doc.Policy, h.path, h.doc.Index
			if needsHistory(c.Base, c.New) {
				hp := h.path
				if hasBase {
					hp = b.path
				}
				if in.EarlierResourceHashes, err = earlierResourceHashes(ctx, root, base, hp, k); err != nil {
					return nil, err
				}
			}
		}
		res, err := classify.Classify(in)
		if err != nil {
			return nil, err
		}
		c.Labels = res.Labels
		changes = append(changes, c)
		line := 0
		if hasHead {
			line = h.doc.Line
		}
		out = append(out, changeFindings(c, res, line)...)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	kept, _ := base.Ignore.Apply(out, now)
	if kept == nil {
		kept = []findings.Finding{}
	}
	findings.Sort(kept)
	return &ChangedResult{Findings: kept, Changes: changes}, nil
}

// policyFile reports whether a changed path may hold policies.
func policyFile(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".yaml", ".yml", ".json":
		return !skipPath(p)
	}
	return false
}

// identity keys one policy across the base and the working tree: the layout
// cluster (or the path when the path is outside the layout), kind, namespace
// and name. Per-cluster copies of one policy therefore stay apart.
func identity(ws *workspace.Workspace, p string, obj v1alpha1.PolicyObject) string {
	where := "path:" + p
	if ws != nil {
		if info, ok := ws.MatchPath(p); ok {
			where = "cluster:" + info.Cluster
		}
	}
	return strings.Join([]string{where, obj.PolicyKind(), obj.GetNamespace(), obj.GetName()}, "\x00")
}

// sameSpec reports whether two objects have canonically equal specs.
func sameSpec(a, b v1alpha1.PolicyObject) bool {
	ja, err1 := canon.JSON(a.PolicySpec())
	jb, err2 := canon.JSON(b.PolicySpec())
	return err1 == nil && err2 == nil && string(ja) == string(jb)
}

// needsHistory reports whether Revert detection must read history: the new
// resource exists and differs from the base resource.
func needsHistory(base, head v1alpha1.PolicyObject) bool {
	nh := resourceHash(head)
	if nh == "" {
		return false
	}
	return base == nil || resourceHash(base) != nh
}

// resourceHash is render.EmbeddedHash of spec.resource, or "" when absent or unreadable.
func resourceHash(p v1alpha1.PolicyObject) string {
	if p == nil {
		return ""
	}
	return embeddedHash(p.PolicySpec().ResourceObject())
}

// candidateHash is render.EmbeddedHash of spec.candidate, or "".
func candidateHash(p v1alpha1.PolicyObject) string {
	if p == nil {
		return ""
	}
	return embeddedHash(p.PolicySpec().CandidateObject())
}

func embeddedHash(u *unstructured.Unstructured, err error) string {
	if err != nil || u == nil {
		return ""
	}
	h, err := render.EmbeddedHash(u)
	if err != nil {
		return ""
	}
	return h
}

// earlierResourceHashes reads every version of path on the base branch (at
// most HistoryLimit commits) and returns the resource hashes of the policy
// with this identity. A version that cannot be read, such as one larger than
// manifest.MaxFileBytes, is left out: Revert cannot match it, which only
// makes the change stricter.
func earlierResourceHashes(ctx context.Context, root string, base *Base, p, key string) ([]string, error) {
	commits, err := resourceHistory(ctx, root, base.Rev, p, HistoryLimit)
	if err != nil || len(commits) == 0 {
		return nil, err
	}
	specs := make([]string, len(commits))
	for i, c := range commits {
		specs[i] = c + ":" + p
	}
	blobs, err := catFileEach(ctx, root, specs)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, b := range blobs {
		if b == nil {
			continue
		}
		for _, d := range manifest.Parse(p, b) {
			if d.Policy == nil || identity(base.Workspace, p, d.Policy) != key {
				continue
			}
			if h := resourceHash(d.Policy); h != "" && !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	return out, nil
}

// catFileEach is catFileBatch for reads where one failure must not hide the
// rest. One blob over manifest.MaxFileBytes fails a whole batch, so when the
// batch fails it reads each spec on its own and leaves out (nil) the ones
// that fail. Only a done ctx is an error.
func catFileEach(ctx context.Context, root string, specs []string) ([][]byte, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	if blobs, err := catFileBatch(ctx, root, specs); err == nil {
		return blobs, nil
	}
	blobs := make([][]byte, len(specs))
	for i, s := range specs {
		b, err := catFileBatch(ctx, root, []string{s})
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if err == nil {
			blobs[i] = b[0]
		}
	}
	return blobs, nil
}

// changeFindings turns one classified change into findings.
func changeFindings(c Change, res classify.Result, line int) []findings.Finding {
	obj := c.New
	if obj == nil {
		obj = c.Base
	}
	obs := findings.Observed{File: c.Path, Kind: obj.PolicyKind(), Namespace: obj.GetNamespace(), Name: obj.GetName()}
	var out []findings.Finding
	var measured []string
	for _, l := range res.Labels {
		code, ok := l.Finding()
		if !ok {
			continue
		}
		if code == findings.CLS001 {
			measured = append(measured, string(l))
			continue
		}
		o := obs
		o.Detail = string(l) + ": " + res.Reasons[l]
		f := findings.New(code, o)
		f.Line = line
		out = append(out, f)
	}
	if len(measured) > 0 {
		o := obs
		o.Detail = strings.Join(measured, ", ") + ": " + measuredEvidenceDetail(c.New)
		f := findings.New(findings.CLS001, o)
		f.Line = line
		out = append(out, f)
	}
	if c.New != nil && resourceHash(c.New) != "" && candidateHash(c.New) != "" && candidateHash(c.New) != candidateHash(c.Base) {
		f := findings.New(findings.CNP010, obs)
		f.Line = line
		out = append(out, f)
	}
	return consentHints(findings.ApplyConsents(out, HonouredConsents(c.New)), c.New)
}

// HonouredConsents returns the consents that the policy's
// policy.nomothetes.io/consents annotation gives its current spec: the
// entries bound to render.DesiredSpecHash of that spec (design §16.3 item
// 3), minus `unshadowed`, because an annotation a person writes can never
// stand in for measured evidence (design principle 3). An entry kept from an
// earlier change names other content and is not honoured, so a later change
// to spec.resource or spec.candidate needs a new entry. A malformed
// annotation (SPEC-002) or a spec that cannot be hashed gives none.
// `inconclusive` is returned like any other consent: it clears only the
// EVAL-* codes, which lint and verify never emit, and never VER-001.
func HonouredConsents(p v1alpha1.PolicyObject) []findings.Consent {
	if p == nil {
		return nil
	}
	entries, err := findings.ParseConsentAnnotation(p.GetAnnotations()[v1alpha1.AnnotationConsents])
	if err != nil {
		return nil
	}
	cs := findings.ConsentsFor(entries, desiredHash(p))
	return slices.DeleteFunc(cs, func(c findings.Consent) bool { return c == findings.ConsentUnshadowed })
}

// desiredHash is render.DesiredSpecHash of the policy's spec, or "" when it
// cannot be computed ("" matches no consent).
func desiredHash(p v1alpha1.PolicyObject) string {
	h, err := render.DesiredSpecHash(p.PolicySpec())
	if err != nil {
		return ""
	}
	return h
}

// consentHints adds to each CLS-002 or CLS-003 finding that is not consented
// the exact annotation line that consents to this change's CLS-002 and CLS-003
// findings, as `nomo gitops write` prints it in PR.md, and says when the
// file's entry for that consent approves other content. Only the human who
// approves the change adds the line (design §16.3 item 3); the plugin's hook
// asks before Claude writes it.
func consentHints(fs []findings.Finding, p v1alpha1.PolicyObject) []findings.Finding {
	h := ""
	if p != nil {
		h = desiredHash(p)
	}
	var needed []findings.Consent
	missing := false
	for _, f := range fs {
		if f.Code == findings.CLS002 || f.Code == findings.CLS003 {
			needed = append(needed, f.Consent)
			missing = missing || !f.Consented
		}
	}
	if !missing || h == "" {
		return fs
	}
	bound, err := findings.BindConsents(needed, h)
	if err != nil {
		return fs
	}
	line := v1alpha1.AnnotationConsents + ": " + findings.FormatConsentAnnotation(bound)
	entries, _ := findings.ParseConsentAnnotation(p.GetAnnotations()[v1alpha1.AnnotationConsents])
	for i, f := range fs {
		if (f.Code != findings.CLS002 && f.Code != findings.CLS003) || f.Consented {
			continue
		}
		if slices.ContainsFunc(entries, func(b findings.BoundConsent) bool { return b.Consent == f.Consent }) {
			fs[i].Observed.Detail += "; the file's " + string(f.Consent) + " entry approves other content"
		}
		fs[i].Observed.Detail += "; to consent, a human adds the line " + line
	}
	return fs
}

// measuredEvidenceDetail explains, offline, why a label that needs measured
// evidence is not satisfied. Lint can check only the shape of a promotion
// record or an accepted annotation; `verify` checks them against the cluster.
func measuredEvidenceDetail(p v1alpha1.PolicyObject) string {
	if p == nil {
		return "no policy"
	}
	var parts []string
	ann := p.GetAnnotations()
	if v, ok := ann[v1alpha1.AnnotationPromotion]; ok {
		rec, err := v1alpha1.ParsePromotionRecord(v)
		switch {
		case err != nil:
			parts = append(parts, "the promotion record is malformed")
		case rec.ContentHash != resourceHash(p):
			parts = append(parts, "the promotion record's contentHash does not match spec.resource")
		default:
			parts = append(parts, "promotion record present, unverified offline (nomo verify checks it)")
		}
	} else {
		parts = append(parts, "no promotion record")
	}
	if _, ok := ann[v1alpha1.AnnotationAccepted]; ok {
		parts = append(parts, "accepted annotation present, unverified offline (needs a gates.bypassApprovers review)")
	}
	return strings.Join(parts, "; ")
}

// layoutPrefix is the fixed part of the layout before its first token, up to
// the last slash: "nomothetes/" for the default layout.
func layoutPrefix(ws *workspace.Workspace) string {
	if ws == nil {
		return ""
	}
	l := ws.Layout
	if i := strings.Index(l, "{"); i >= 0 {
		l = l[:i]
	}
	if i := strings.LastIndex(l, "/"); i >= 0 {
		return l[:i+1]
	}
	return ""
}
