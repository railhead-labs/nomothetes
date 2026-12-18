package verify

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/classify"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// GateCodes are the codes verify reports from lint.Changed. Others depend on
// the cluster or on a Cilium minor the repository does not record; `check`
// and `plan` report them. CLS-001 is recomputed here; VER-001 is verify's own.
var GateCodes = []findings.Code{
	findings.SPEC001, findings.SPEC002, findings.SPEC003, findings.LAYOUT001, findings.CNP006,
	findings.CNP010, findings.CLS002, findings.CLS003, findings.REV001, findings.BYPASS001, findings.CFG001,
}

// Cluster is read access to one target cluster.
type Cluster interface {
	// UID returns the uid of the kube-system namespace.
	UID(ctx context.Context) (string, error)
	// GetPolicy returns the live ManagedPolicy or ClusterManagedPolicy, or nil when it does not exist.
	// Run treats a nil pointer in the interface (a typed nil) as nil too.
	GetPolicy(ctx context.Context, kind, namespace, name string) (v1alpha1.PolicyObject, error)
}

// Connect opens read access to a workspace cluster (its kubeconfig context).
type Connect func(ctx context.Context, c workspace.Cluster) (Cluster, error)

// EvidenceFunc decides whether the live policy's status.evidence meets the
// gates for the promoted content. It runs only after the record matched the
// live policy and its status is trusted.
type EvidenceFunc func(live v1alpha1.PolicyObject, rec v1alpha1.PromotionRecord, gates workspace.EffectiveGateSet) (ok bool, detail string)

// NoEvidenceYet is the M0 EvidenceFunc: the operator writes no evidence before M2.
func NoEvidenceYet(v1alpha1.PolicyObject, v1alpha1.PromotionRecord, workspace.EffectiveGateSet) (bool, string) {
	return false, "measured evidence is not available before milestone M2"
}

// Options configure Run.
type Options struct {
	Changed lint.ChangedOptions
	// Connect opens clusters; required.
	Connect Connect
	// Reviews reads pull-request reviews; nil outside a pull request.
	Reviews Reviews
	// Evidence evaluates status.evidence; nil means NoEvidenceYet.
	Evidence EvidenceFunc
}

// Result is the outcome of Run.
type Result struct {
	Findings []findings.Finding
	Changes  []lint.Change
	// Errors are environment problems (unreachable cluster, unreadable reviews).
	// Any of them makes the run exit 4 unless a blocking finding already fails it.
	Errors []string
	// ClusterRead is true when a live policy was read.
	ClusterRead bool
}

// Run verifies the changes between opts.Changed.Base and the working tree.
func Run(ctx context.Context, opts Options) (*Result, error) {
	if opts.Evidence == nil {
		opts.Evidence = NoEvidenceYet
	}
	root := opts.Changed.RepoRoot
	if root == "" {
		root = "."
	}
	base, err := lint.ReadBase(ctx, root, opts.Changed.Base)
	if err != nil {
		return nil, err
	}
	// Pin BASE to the commit just resolved, so lint.Changed reads the same
	// workspace and history even if the ref moves during the run.
	changedOpts := opts.Changed
	changedOpts.Base = base.Rev
	cr, err := lint.Changed(ctx, changedOpts)
	if err != nil {
		return nil, err
	}
	r := &runner{opts: opts, ws: base.Workspace, res: &Result{Findings: []findings.Finding{}, Changes: cr.Changes}}
	r.bp = &bypass{reviews: opts.Reviews}
	if base.Workspace != nil {
		r.bp.approvers = base.Workspace.Gates.BypassApprovers
	}
	for _, f := range cr.Findings {
		if slices.Contains(GateCodes, f.Code) {
			r.res.Findings = append(r.res.Findings, f)
		}
	}
	for _, c := range cr.Changes {
		if len(needsMeasured(c.Labels)) > 0 {
			r.res.Findings = append(r.res.Findings, r.measured(ctx, c))
		}
	}
	r.res.Errors = append(r.res.Errors, r.bp.errors...)
	findings.Sort(r.res.Findings)
	return r.res, nil
}

// needsMeasured returns the labels that need measured evidence.
func needsMeasured(labels []classify.Label) []string {
	var out []string
	for _, l := range labels {
		if l.NeedsMeasuredEvidence() {
			out = append(out, string(l))
		}
	}
	return out
}

type runner struct {
	opts Options
	ws   *workspace.Workspace
	res  *Result
	bp   *bypass
}

// measured returns the finding for one change whose labels need measured
// evidence: CLS-001 (consented when a verified record or an approved bypass
// meets the requirement) or VER-001 when the live status cannot be trusted.
func (r *runner) measured(ctx context.Context, c lint.Change) findings.Finding {
	labels := strings.Join(needsMeasured(c.Labels), ", ")
	p := c.New
	obs := findings.Observed{File: c.Path, Kind: p.PolicyKind(), Namespace: p.GetNamespace(), Name: p.GetName()}
	var reasons []string
	untrusted := ""
	by := ""
	if raw, ok := p.GetAnnotations()[v1alpha1.AnnotationPromotion]; ok {
		rec, err := v1alpha1.ParsePromotionRecord(raw)
		if err != nil {
			reasons = append(reasons, "the promotion record is malformed")
		} else {
			by = rec.By
			ok, why, trust := r.checkRecord(ctx, c, rec)
			if ok {
				obs.Detail = labels + ": verified promotion record (" + why + ")"
				f := findings.New(findings.CLS001, obs)
				f.Consented = true
				return f
			}
			reasons = append(reasons, why)
			untrusted = trust
		}
	} else {
		reasons = append(reasons, "no promotion record")
	}
	if _, ok := p.GetAnnotations()[v1alpha1.AnnotationAccepted]; ok {
		ok, why := r.bp.check(ctx, p, by)
		if ok {
			obs.Detail = labels + ": " + why
			f := findings.New(findings.CLS001, obs)
			f.Consented = true
			return f
		}
		reasons = append(reasons, why)
	}
	obs.Detail = labels + ": " + strings.Join(reasons, "; ")
	if untrusted != "" {
		// StatusTrusted's reason can name a field manager that a cluster
		// client chose. The reasons above are nomo's fixed text; it is added
		// only here, in the finding's observed detail.
		obs.Detail += "; trust check: " + untrusted
		return findings.New(findings.VER001, obs)
	}
	return findings.New(findings.CLS001, obs)
}

// checkRecord checks a promotion record against the BASE workspace and the
// live cluster. It returns whether the record meets the requirement, why, and
// a non-empty reason when the live status is not trusted. That third value is
// StatusTrusted's reason, built from cluster data (a field-manager name), so
// it goes only into the finding's observed detail; the second is then fixed
// text.
func (r *runner) checkRecord(ctx context.Context, c lint.Change, rec v1alpha1.PromotionRecord) (bool, string, string) {
	p := c.New
	if h := resourceHash(p); h == "" || h != rec.ContentHash {
		return false, "the promotion record's contentHash does not match spec.resource", ""
	}
	if r.ws == nil {
		return false, "BASE has no workspace, so the record's cluster cannot be checked", ""
	}
	info, ok := r.ws.MatchPath(c.Path)
	if !ok {
		return false, "the file is outside the workspace layout", ""
	}
	cluster, ok := clusterByName(r.ws, info.Cluster)
	if !ok {
		return false, fmt.Sprintf("cluster %q is not in the BASE workspace", info.Cluster), ""
	}
	if rec.Cluster != cluster.ClusterUID {
		return false, fmt.Sprintf("the promotion record's cluster UID differs from that of its directory's cluster %q", cluster.Name), ""
	}
	cl, err := r.opts.Connect(ctx, cluster)
	if err != nil {
		return r.envError("cluster %q: %v", cluster.Name, err)
	}
	uid, err := cl.UID(ctx)
	if err != nil {
		return r.envError("cluster %q: %v", cluster.Name, err)
	}
	if uid != cluster.ClusterUID {
		return r.envError("context %q reaches a cluster whose kube-system uid is not the workspace clusterUID of %q", cluster.Context, cluster.Name)
	}
	live, err := cl.GetPolicy(ctx, p.PolicyKind(), p.GetNamespace(), p.GetName())
	if err != nil {
		return r.envError("cluster %q: read %s: %v", cluster.Name, p.PolicyKind(), err)
	}
	r.res.ClusterRead = true
	switch {
	case isNil(live):
		return false, "the live policy does not exist", ""
	case string(live.GetUID()) != rec.MP:
		return false, "the promotion record names another policy uid", ""
	case live.GetGeneration() != rec.Generation:
		return false, fmt.Sprintf("the live policy is at generation %d, the record at %d", live.GetGeneration(), rec.Generation), ""
	case candidateHash(live) != rec.ContentHash:
		return false, "the live candidate is not the promoted content", ""
	}
	if ok, why := StatusTrusted(live); !ok {
		return false, "live status is not trusted", why
	}
	ok, why := r.opts.Evidence(live, rec, r.ws.EffectiveGates(cluster.Class))
	return ok, why, ""
}

// envError records an environment problem once: one unreachable context
// can fail the record check of several changes.
func (r *runner) envError(format string, args ...any) (bool, string, string) {
	msg := fmt.Sprintf(format, args...)
	if !slices.Contains(r.res.Errors, msg) {
		r.res.Errors = append(r.res.Errors, msg)
	}
	return false, "the promotion record could not be checked (environment error)", ""
}

// isNil reports whether p is nil or holds a nil pointer (a typed nil), whose
// methods would panic.
func isNil(p v1alpha1.PolicyObject) bool {
	if p == nil {
		return true
	}
	v := reflect.ValueOf(p)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

func clusterByName(ws *workspace.Workspace, name string) (workspace.Cluster, bool) {
	for _, c := range ws.Clusters {
		if c.Name == name {
			return c, true
		}
	}
	return workspace.Cluster{}, false
}

func resourceHash(p v1alpha1.PolicyObject) string {
	u, err := p.PolicySpec().ResourceObject()
	return hashOf(u, err)
}

func candidateHash(p v1alpha1.PolicyObject) string {
	u, err := p.PolicySpec().CandidateObject()
	return hashOf(u, err)
}

func hashOf(u *unstructured.Unstructured, err error) string {
	if err != nil || u == nil {
		return ""
	}
	h, err := render.EmbeddedHash(u)
	if err != nil {
		return ""
	}
	return h
}
