package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/selector"
)

// checkCEPGVR is the CiliumEndpoint resource.
var checkCEPGVR = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumendpoints"}

// checkTieredGroup serves the network-policy-api kinds whose presence makes
// check refuse (design §6).
const checkTieredGroup = "policy.networking.k8s.io"

// checkTieredResources are those kinds: AdminNetworkPolicy,
// BaselineAdminNetworkPolicy and ClusterNetworkPolicy (Cilium 1.20 reads
// v1alpha2). check finds their served versions through discovery.
var checkTieredResources = []string{"adminnetworkpolicies", "baselineadminnetworkpolicies", "clusternetworkpolicies"}

// checkDoc identifies the policy document a rendered child came from.
type checkDoc struct {
	File      string
	Line      int
	Kind      string // ManagedPolicy, ClusterManagedPolicy, or a raw Cilium kind
	Namespace string
	Name      string
}

// checkChild is one rendered child and its document.
type checkChild struct {
	Child *render.Child
	Doc   checkDoc
	// refused is true when selector.Analyze reported SPEC-002 for the child:
	// the cilium-agent would refuse it, so Analyze skipped it.
	refused bool
}

// checkResult is everything one check run gathered and computed.
type checkResult struct {
	Analysis  *selector.Analysis
	Config    selector.Config
	Endpoints []selector.Endpoint // nil when the run cannot evaluate
	Children  []checkChild
}

// runCheck evaluates docs against the cluster behind k: it reads
// nomothetes-info from a.OperatorNamespace, the CiliumEndpoints, CNPs, CCNPs,
// NetworkPolicies and tiered-policy objects, renders each MP or CMP with
// render.Render and calls selector.Analyze. `check` (M0.06) and `plan`
// (M0.07) both call it.
//
// Findings name the policy document (File, Line, Kind, Namespace, Name).
// Besides selector.Analyze's codes, runCheck reports SPEC-001 for a document
// that does not parse, SPEC-003 for one the renderer refuses, CNP-013 and
// CNP-014 for removed or deprecated L7 rule types, and EVAL-001, EVAL-002 or
// EVAL-004 when the cluster cannot be evaluated. A document that is neither an
// MP, a CMP nor a raw cilium.io/v2 CNP or CCNP is skipped. An MP or raw CNP
// without metadata.namespace, a document without metadata.name, or a CMP with
// metadata.namespace is a usage error. A nomothetes-info that
// nomoinfo.FromConfigMap cannot read, another schema included, is an
// environment error (exit 4) that no consent clears (design §10 and §16.3
// item 4).
//
// runCheck applies no consent: every finding it returns has Consented false.
// plan applies --accept with findings.ApplyConsents and writes a plan file
// when findings.Cleared holds. Every inconclusive finding runCheck returns is
// EVAL-001 to EVAL-004, which findings.ConsentInconclusive clears (design
// §16.3 item 4); a cleared result still exits 3.
func runCheck(ctx context.Context, a *App, k *Kube, docs []manifest.Document) (*selector.Analysis, error) {
	res, err := gatherCheck(ctx, a, k, docs)
	if err != nil {
		return nil, err
	}
	return res.Analysis, nil
}

// gatherCheck is runCheck plus the data `check --explain-selector` needs. It
// only reads. When any finding is inconclusive it evaluates no endpoint:
// refuse rather than guess (design principle 6).
func gatherCheck(ctx context.Context, a *App, k *Kube, docs []manifest.Document) (*checkResult, error) {
	res := &checkResult{}
	info, fs, err := checkReadInfo(ctx, a, k)
	if err != nil {
		return nil, err
	}
	minor := 0
	var protected []string
	if info != nil {
		minor = nomoinfo.CiliumMinor(info.Cilium.Version)
		cfg, cfgFindings := selector.ConfigFromInfo(info.Cilium.Config, minor)
		res.Config = cfg
		fs = append(fs, cfgFindings...)
		protected = info.ProtectedNamespaces
		if off, _ := nomoinfo.ParseBool(info.Cilium.Config.DisableEndpointCRD); off {
			fs = append(fs, findings.New(findings.EVAL002, findings.Observed{Detail: "cilium-config disable-endpoint-crd is true"}))
		}
	}
	live, err := checkListPolicies(ctx, k)
	if err != nil {
		return nil, err
	}
	eps, epFindings, err := checkListEndpoints(ctx, k)
	if err != nil {
		return nil, err
	}
	fs = append(fs, epFindings...)
	tiered, tieredFindings, err := checkTiered(ctx, k)
	if err != nil {
		return nil, err
	}
	fs = append(fs, tieredFindings...)
	children, replace, docFindings, err := checkRender(ctx, k, docs, live, minor)
	if err != nil {
		return nil, err
	}
	fs = append(fs, docFindings...)
	if slices.ContainsFunc(fs, func(f findings.Finding) bool { return f.Severity == findings.Inconclusive }) {
		eps = nil
	}
	add := make([]*render.Child, len(children))
	for i, c := range children {
		add[i] = c.Child
	}
	an, err := selector.Analyze(selector.AnalyzeInput{
		Config:                res.Config,
		Endpoints:             eps,
		Live:                  live,
		Replace:               replace,
		Add:                   add,
		TieredPoliciesPresent: tiered,
		ProtectedNamespaces:   protected,
	})
	if err != nil {
		return nil, err
	}
	for i, c := range children {
		o := c.Child.Object
		children[i].refused = slices.ContainsFunc(an.Findings, func(f findings.Finding) bool {
			return f.Code == findings.SPEC002 && f.Observed.Kind == o.GetKind() && f.Observed.Namespace == o.GetNamespace() && f.Observed.Name == o.GetName()
		})
		fs = append(fs, checkL7TypeFindings(c, minor)...)
	}
	fs = append(fs, checkRelabel(an.Findings, children)...)
	an.Findings = checkDedupe(fs)
	res.Analysis, res.Endpoints, res.Children = an, eps, children
	return res, nil
}

// checkReadInfo reads nomothetes-info. A missing or stale ConfigMap is
// EVAL-004 and returns no Info. A ConfigMap that nomoinfo.FromConfigMap
// cannot read is an environment error (exit 4), never EVAL-004: another
// schema is CLI/operator skew outside N and N-1 (design §10), which no
// consent clears (design §16.3 item 4), and bad JSON is a fault to fix, not
// a gap in what check can see. Returning an error, not a finding, means plan
// has nothing that --accept inconclusive could clear. Any other read error
// (for example a missing nomothetes-view-info binding) is an environment
// error too.
func checkReadInfo(ctx context.Context, a *App, k *Kube) (*nomoinfo.Info, []findings.Finding, error) {
	eval004 := func(detail string) []findings.Finding {
		return []findings.Finding{findings.New(findings.EVAL004, findings.Observed{Namespace: a.OperatorNamespace, Name: nomoinfo.Name, Detail: detail})}
	}
	cm, err := k.Clientset.CoreV1().ConfigMaps(a.OperatorNamespace).Get(ctx, nomoinfo.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, eval004("ConfigMap not found; is the Nomothetes operator installed?"), nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read ConfigMap %s/%s (needs the nomothetes-view-info Role): %w", a.OperatorNamespace, nomoinfo.Name, err)
	}
	info, err := nomoinfo.FromConfigMap(cm)
	if err != nil {
		return nil, nil, fmt.Errorf("read ConfigMap %s/%s: %w (CLI/operator skew beyond N and N-1 is unsupported; no consent clears this)", a.OperatorNamespace, nomoinfo.Name, err)
	}
	if info.Stale(a.Now()) {
		return nil, eval004("last updated " + info.UpdatedAt.UTC().Format(time.RFC3339) + "; the operator may be down"), nil
	}
	return info, nil, nil
}

func checkList(ctx context.Context, k *Kube, gvr schema.GroupVersionResource, limit int64) ([]*unstructured.Unstructured, error) {
	l, err := k.Dynamic.Resource(gvr).List(ctx, metav1.ListOptions{Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]*unstructured.Unstructured, len(l.Items))
	for i := range l.Items {
		out[i] = &l.Items[i]
	}
	return out, nil
}

// checkListPolicies lists every CNP, CCNP and NetworkPolicy. Cilium kinds
// that are not served are an environment error: check needs Cilium.
func checkListPolicies(ctx context.Context, k *Kube) (selector.Policies, error) {
	var p selector.Policies
	for _, kind := range []kinds.Kind{kinds.CiliumNetworkPolicy, kinds.CiliumClusterwideNetworkPolicy} {
		items, err := checkList(ctx, k, kind.GVR(), 0)
		if apierrors.IsNotFound(err) {
			return p, fmt.Errorf("%s %s is not served; check needs Cilium", kind.APIVersion(), kind.Kind)
		}
		if err != nil {
			return p, fmt.Errorf("list %s: %w", kind.Resource, err)
		}
		p.Cilium = append(p.Cilium, items...)
	}
	nps, err := k.Clientset.NetworkingV1().NetworkPolicies(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return p, fmt.Errorf("list networkpolicies: %w", err)
	}
	for i := range nps.Items {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&nps.Items[i])
		if err != nil {
			return p, err
		}
		u := &unstructured.Unstructured{Object: m}
		u.SetAPIVersion("networking.k8s.io/v1")
		u.SetKind("NetworkPolicy")
		p.NetworkPolicies = append(p.NetworkPolicies, u)
	}
	return p, nil
}

// checkListEndpoints lists the CiliumEndpoints, sorted by namespace and name.
// Endpoints without an identity yet are skipped. A CiliumEndpoint resource
// that is not served or cannot be listed is EVAL-002 ("disabled or
// unreadable"); any other list error is an environment error.
func checkListEndpoints(ctx context.Context, k *Kube) ([]selector.Endpoint, []findings.Finding, error) {
	items, err := checkList(ctx, k, checkCEPGVR, 0)
	switch {
	case apierrors.IsNotFound(err):
		return nil, []findings.Finding{findings.New(findings.EVAL002, findings.Observed{Detail: "cilium.io/v2 CiliumEndpoint is not served"})}, nil
	case apierrors.IsForbidden(err):
		return nil, []findings.Finding{findings.New(findings.EVAL002, findings.Observed{Detail: "cannot list ciliumendpoints.cilium.io: forbidden"})}, nil
	case err != nil:
		return nil, nil, fmt.Errorf("list ciliumendpoints: %w", err)
	}
	eps := []selector.Endpoint{}
	for _, it := range items {
		e, err := selector.EndpointFromCEP(it)
		if errors.Is(err, selector.ErrNoIdentity) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		eps = append(eps, e)
	}
	slices.SortFunc(eps, func(x, y selector.Endpoint) int {
		return cmp.Or(cmp.Compare(x.Namespace, y.Namespace), cmp.Compare(x.Name, y.Name))
	})
	return eps, nil, nil
}

// checkTiered reports whether any tiered network-policy-api object exists. It
// reads discovery for the served versions of checkTieredGroup and lists each
// served tiered kind once, at the version discovery reports, so a kind served
// at a version check has never seen still counts. A kind that is not served is
// skipped. A served kind that cannot be listed, or a group version discovery
// cannot read, is EVAL-001: check cannot rule tiered policies out.
func checkTiered(ctx context.Context, k *Kube) (bool, []findings.Finding, error) {
	disc := k.Clientset.Discovery()
	groups, err := disc.ServerGroups()
	if err != nil {
		return false, nil, fmt.Errorf("discovery: %w", err)
	}
	present := false
	var fs []findings.Finding
	listed := map[string]bool{}
	for _, g := range groups.Groups {
		if g.Name != checkTieredGroup {
			continue
		}
		for _, v := range g.Versions {
			rl, err := disc.ServerResourcesForGroupVersion(v.GroupVersion)
			if err != nil {
				fs = append(fs, findings.New(findings.EVAL001, findings.Observed{Detail: "cannot discover " + v.GroupVersion + ": " + err.Error()}))
				continue
			}
			for _, r := range rl.APIResources {
				if !slices.Contains(checkTieredResources, r.Name) || listed[r.Name] {
					continue
				}
				listed[r.Name] = true
				items, err := checkList(ctx, k, schema.GroupVersionResource{Group: checkTieredGroup, Version: v.Version, Resource: r.Name}, 1)
				switch {
				case apierrors.IsNotFound(err): // removed since discovery
				case apierrors.IsForbidden(err):
					fs = append(fs, findings.New(findings.EVAL001, findings.Observed{Detail: "cannot list " + r.Name + "." + checkTieredGroup + ": forbidden"}))
				case err != nil:
					return false, nil, fmt.Errorf("list %s: %w", r.Name, err)
				case len(items) > 0:
					present = true
				}
			}
		}
	}
	return present, fs, nil
}

// checkRender renders every policy document. It returns the children, the
// live objects they replace, and SPEC-001 and SPEC-003 findings.
func checkRender(ctx context.Context, k *Kube, docs []manifest.Document, live selector.Policies, minor int) ([]checkChild, []*unstructured.Unstructured, []findings.Finding, error) {
	var children []checkChild
	var replace []*unstructured.Unstructured
	var fs []findings.Finding
	for _, d := range docs {
		if d.Err != nil {
			f := findings.New(findings.SPEC001, findings.Observed{File: d.Path, Detail: d.Err.Error()})
			f.Line = d.Line
			fs = append(fs, f)
			continue
		}
		owner, spec, doc, ok, err := checkSource(ctx, k, d)
		if err != nil {
			return nil, nil, nil, err
		}
		if !ok {
			continue
		}
		r, err := render.Render(owner, spec, render.Options{CiliumMinor: minor})
		if render.IsInvalidSpec(err) {
			f := findings.New(findings.SPEC003, findings.Observed{File: doc.File, Kind: doc.Kind, Namespace: doc.Namespace, Name: doc.Name, Detail: err.Error()})
			f.Line = doc.Line
			fs = append(fs, f)
			continue
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s:%d: render: %w", doc.File, doc.Line, err)
		}
		for _, c := range r.Children() {
			children = append(children, checkChild{Child: c, Doc: doc})
		}
		replace = append(replace, checkReplaced(live, owner, r, d.Policy != nil)...)
	}
	return children, replace, fs, nil
}

// checkSource returns the owner and spec to render for one document. An MP or
// CMP renders as written; its owner uid comes from the live object. The
// candidate's spec.log.value carries that uid and its name follows its content
// hash, so candidate names match the operator's. An MP or CMP not yet in the
// cluster renders with no uid, so its candidate name is provisional. That
// includes a cluster without the Nomothetes CRDs, where the Get fails with
// NoKindMatchError: with no CRD there is no live object. A raw
// cilium.io/v2 CNP or CCNP renders as the resource of an MP or CMP with the
// same name. ok is false for any other document.
func checkSource(ctx context.Context, k *Kube, d manifest.Document) (owner render.Owner, spec *v1alpha1.ManagedPolicySpec, doc checkDoc, ok bool, err error) {
	doc = checkDoc{File: d.Path, Line: d.Line}
	if p := d.Policy; p != nil {
		doc.Kind, doc.Namespace, doc.Name = p.PolicyKind(), p.GetNamespace(), p.GetName()
		switch {
		case p.GetName() == "":
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s needs metadata.name", d.Path, d.Line, p.PolicyKind())
		case p.ClusterScoped() && p.GetNamespace() != "":
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s %s must not set metadata.namespace", d.Path, d.Line, p.PolicyKind(), p.GetName())
		case !p.ClusterScoped() && p.GetNamespace() == "":
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s %s needs metadata.namespace", d.Path, d.Line, p.PolicyKind(), p.GetName())
		}
		owner = render.OwnerOf(p)
		livePolicy := v1alpha1.NewPolicyObject(p.PolicyKind())
		err := k.Client.Get(ctx, client.ObjectKey{Namespace: p.GetNamespace(), Name: p.GetName()}, livePolicy)
		switch {
		case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
			owner.UID = ""
		case err != nil:
			return owner, nil, doc, false, fmt.Errorf("read %s %s: %w", p.PolicyKind(), p.GetName(), err)
		default:
			owner.UID = livePolicy.GetUID()
		}
		return owner, p.PolicySpec(), doc, true, nil
	}
	o := d.Object
	if o == nil {
		return owner, nil, doc, false, nil
	}
	kind, known := kinds.Lookup(o.GetAPIVersion(), o.GetKind())
	if !known || (kind.Kind != kinds.CiliumNetworkPolicy.Kind && kind.Kind != kinds.CiliumClusterwideNetworkPolicy.Kind) {
		return owner, nil, doc, false, nil
	}
	doc.Kind, doc.Namespace, doc.Name = o.GetKind(), o.GetNamespace(), o.GetName()
	if o.GetName() == "" {
		return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s needs metadata.name", d.Path, d.Line, o.GetKind())
	}
	owner = render.Owner{Kind: v1alpha1.KindClusterManagedPolicy, Name: o.GetName()}
	if kind.Namespaced {
		if o.GetNamespace() == "" {
			return owner, nil, doc, false, exitcode.Usagef("%s:%d: %s %s needs metadata.namespace", d.Path, d.Line, o.GetKind(), o.GetName())
		}
		owner.Kind, owner.Namespace = v1alpha1.KindManagedPolicy, o.GetNamespace()
	}
	return owner, &v1alpha1.ManagedPolicySpec{Resource: &runtime.RawExtension{Raw: d.JSON}}, doc, true, nil
}

// checkReplaced returns the live objects a change replaces: those carrying
// the owner's label (MPs and CMPs only), and the object its primary would
// overwrite.
func checkReplaced(live selector.Policies, owner render.Owner, r *render.Result, managed bool) []*unstructured.Unstructured {
	children := r.Children()
	if len(children) == 0 {
		return nil
	}
	kind := children[0].Object.GetKind()
	var out []*unstructured.Unstructured
	for _, o := range live.Cilium {
		if o.GetKind() != kind || o.GetNamespace() != owner.Namespace {
			continue
		}
		owned := managed && o.GetLabels()[v1alpha1.LabelOwner] == owner.LabelValue()
		overwritten := r.Primary != nil && o.GetName() == r.Primary.Object.GetName()
		if owned || overwritten {
			out = append(out, o)
		}
	}
	return out
}

// checkL7TypeFindings returns CNP-013 when a child uses an L7 rule type that
// this Cilium minor removed (Kafka, l7proto and l7 are gone in 1.20), and
// CNP-014 when the type is only deprecated (1.18 and 1.19). An unknown minor
// counts as the newest.
func checkL7TypeFindings(c checkChild, minor int) []findings.Finding {
	types := checkL7Types(c.Child.Object)
	if len(types) == 0 {
		return nil
	}
	code := findings.CNP014
	if minor == 0 || minor >= 20 {
		code = findings.CNP013
	}
	f := findings.New(code, findings.Observed{File: c.Doc.File, Kind: c.Doc.Kind, Namespace: c.Doc.Namespace, Name: c.Doc.Name, Detail: strings.Join(types, ", ")})
	f.Line = c.Doc.Line
	return []findings.Finding{f}
}

// checkL7Types lists the Kafka, l7proto and l7 rule types in o's allow rules.
func checkL7Types(o *unstructured.Unstructured) []string {
	seen := map[string]bool{}
	rules := []any{o.Object["spec"]}
	if specs, ok := o.Object["specs"].([]any); ok {
		rules = append(rules, specs...)
	}
	for _, r := range rules {
		rm, _ := r.(map[string]any)
		for _, dir := range []string{"ingress", "egress"} {
			entries, _ := rm[dir].([]any)
			for _, e := range entries {
				em, _ := e.(map[string]any)
				ports, _ := em["toPorts"].([]any)
				for _, p := range ports {
					pm, _ := p.(map[string]any)
					l7, _ := pm["rules"].(map[string]any)
					if list, _ := l7["kafka"].([]any); len(list) > 0 {
						seen["kafka"] = true
					}
					if s, _ := l7["l7proto"].(string); s != "" {
						seen["l7proto"] = true
					}
					if list, _ := l7["l7"].([]any); len(list) > 0 {
						seen["l7"] = true
					}
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

// checkRelabel points findings that name a rendered child at the child's
// document, so they name the policy file and the ignore file can match them.
func checkRelabel(fs []findings.Finding, children []checkChild) []findings.Finding {
	byChild := map[string]checkDoc{}
	for _, c := range children {
		o := c.Child.Object
		byChild[o.GetKind()+"/"+o.GetNamespace()+"/"+o.GetName()] = c.Doc
	}
	out := slices.Clone(fs)
	for i, f := range out {
		d, ok := byChild[f.Observed.Kind+"/"+f.Observed.Namespace+"/"+f.Observed.Name]
		if !ok {
			continue
		}
		out[i].Observed = findings.Observed{File: d.File, Kind: d.Kind, Namespace: d.Namespace, Name: d.Name, Detail: f.Observed.Detail}
		out[i].Line = d.Line
	}
	return out
}

// checkDedupe drops repeated findings, such as CNP-003 for both children of
// one policy. It never returns nil.
func checkDedupe(fs []findings.Finding) []findings.Finding {
	seen := map[string]bool{}
	out := []findings.Finding{}
	for _, f := range fs {
		key := fmt.Sprintf("%s|%d|%#v", f.Code, f.Line, f.Observed)
		if !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

// newCheckCmd is `nomo check FILE... --context C [--explain-selector]`.
func newCheckCmd(a *App) *cobra.Command {
	var contextName, window string
	var explain, estimate bool
	cmd := &cobra.Command{
		Use:   "check FILE... --context C",
		Short: "Evaluate policies against a live cluster (read-only)",
		Long: `check renders each ManagedPolicy, ClusterManagedPolicy or raw Cilium policy in
FILE... with the shared renderer and evaluates it against the cluster's
CiliumEndpoints. It lists endpoint-directions whose default-deny changes
(flips), endpoints where a candidate's allows apply at once (widening), and
endpoint-ports where a candidate switches L7 filtering off (l7-bypass).
check only reads. Its evidence label is "estimate".

check takes no --accept and applies no consent. In JSON output each
finding's "consent" names the plan --accept value that clears it.
plan --accept inconclusive clears the cannot-evaluate findings EVAL-001
to EVAL-004 (never VER-001 or WAVE-002); check still exits 3 for them.

Exit codes: 0 pass, 1 blocking finding, 2 usage, 3 cannot evaluate,
4 environment.`,
		RunE: a.run(func(cmd *cobra.Command, args []string) error {
			switch {
			case estimate:
				return exitcode.Usagef("--estimate replays recorded history; it arrives in milestone M5")
			case cmd.Flags().Changed("window"):
				return exitcode.Usagef("--window sets the --estimate window; it arrives in milestone M5")
			case contextName == "":
				return exitcode.Usagef("--context is required; nomo never uses the current context")
			case len(args) == 0:
				return exitcode.Usagef("check needs at least one FILE or DIR")
			}
			docs, err := manifest.ReadPaths(args)
			if err != nil {
				return err
			}
			if len(docs) == 0 {
				return exitcode.Usagef("no YAML or JSON documents found in %s", strings.Join(args, " "))
			}
			k, err := a.NewKube(contextName)
			if err != nil {
				return err
			}
			res, err := gatherCheck(cmd.Context(), a, k, docs)
			if err != nil {
				return err
			}
			env := checkEnvelope(res, contextName, explain)
			env.SetExitFromFindings(a.FailOn)
			k.Warnings.DrainInto(env)
			return a.Emit(env, checkTable(env))
		}),
	}
	f := cmd.Flags()
	f.StringVar(&contextName, "context", "", "kubeconfig context to evaluate against (required)")
	f.BoolVar(&explain, "explain-selector", false, "show which identity labels each selector matched or missed")
	f.BoolVar(&estimate, "estimate", false, "replay recorded history (milestone M5; not available yet)")
	f.StringVar(&window, "window", "", "history window for --estimate (milestone M5; not available yet)")
	return cmd
}

// checkItem is one CheckResult item. Type is "flip", "widening", "l7-bypass"
// or "selector" (--explain-selector). Strings from the cluster or the policy
// files sit in Observed.
type checkItem struct {
	Type      string        `json:"type"`
	Direction string        `json:"direction,omitempty"`
	Before    *bool         `json:"before,omitempty"` // flip: default-deny before the change
	After     *bool         `json:"after,omitempty"`  // flip: default-deny after the change
	Port      int32         `json:"port,omitempty"`
	Protocol  string        `json:"protocol,omitempty"`
	Identity  int64         `json:"identity,omitempty"`
	Matched   *bool         `json:"matched,omitempty"` // selector
	Rule      string        `json:"rule,omitempty"`    // selector: "spec" or "specs[N]"
	Observed  checkObserved `json:"observed"`
}

type checkObserved struct {
	Namespace    string             `json:"namespace,omitempty"` // the endpoint's namespace
	Endpoint     string             `json:"endpoint,omitempty"`  // the CiliumEndpoint name
	Candidate    string             `json:"candidate,omitempty"` // candidate child name
	Policy       string             `json:"policy,omitempty"`    // selector: child name
	Requirements []checkRequirement `json:"requirements,omitempty"`
}

type checkRequirement struct {
	Requirement string `json:"requirement"`
	Met         bool   `json:"met"`
}

// checkEnvelope builds the CheckResult envelope. Complete is false when any
// finding is inconclusive, whether or not a consent clears it: check applies
// no consent, so every finding keeps Consented false and the exit code is
// findings.ExitCode of the findings as they are. A finding's Consent names
// the plan --accept value that clears it ("inconclusive" for EVAL-001 to
// EVAL-004, design §16.3 item 4).
func checkEnvelope(res *checkResult, contextName string, explain bool) *envelope.Envelope {
	env := envelope.New("CheckResult", envelope.Estimate, envelope.DataPathAPIServer)
	env.Context = contextName
	an := res.Analysis
	for _, f := range an.Flips {
		before, after := f.Before, f.After
		env.Items = append(env.Items, checkItem{Type: "flip", Direction: string(f.Direction), Before: &before, After: &after,
			Identity: f.Endpoint.Identity, Observed: checkObserved{Namespace: f.Endpoint.Namespace, Endpoint: f.Endpoint.Name}})
	}
	for _, w := range an.Widening {
		env.Items = append(env.Items, checkItem{Type: "widening", Direction: string(w.Direction), Identity: w.Endpoint.Identity,
			Observed: checkObserved{Namespace: w.Endpoint.Namespace, Endpoint: w.Endpoint.Name, Candidate: w.Candidate}})
	}
	for _, b := range an.L7Bypass {
		env.Items = append(env.Items, checkItem{Type: "l7-bypass", Direction: string(b.Direction), Port: b.Port, Protocol: b.Protocol,
			Identity: b.Endpoint.Identity, Observed: checkObserved{Namespace: b.Endpoint.Namespace, Endpoint: b.Endpoint.Name, Candidate: b.Candidate}})
	}
	if explain {
		env.Items = append(env.Items, checkExplainItems(res)...)
	}
	env.Findings = append(env.Findings, an.Findings...)
	for _, f := range an.Findings {
		if f.Severity == findings.Inconclusive {
			env.Complete = false
		}
	}
	return env
}

// checkExplainItems returns one "selector" item per rendered rule and
// endpoint that the selector matched or missed by exactly one requirement.
// A child that Analyze skipped gets no items: Analyze reports SPEC-002 and
// skips a child for any reason the cilium-agent would refuse it (an invalid
// selector in any rule, an entry that combines two peer kinds or toPorts with
// icmps, and the other parsePolicy checks), not only for an invalid subject
// selector.
func checkExplainItems(res *checkResult) []any {
	var out []any
	for _, c := range res.Children {
		if c.refused {
			continue
		}
		o := c.Child.Object
		for _, rs := range checkSelectors(o) {
			for _, e := range res.Endpoints {
				ex, err := selector.Explain(rs.selector, o.GetNamespace(), res.Config, e)
				if err != nil {
					break // parsePolicy refuses this selector too, so the child was skipped above
				}
				unmet := 0
				reqs := make([]checkRequirement, len(ex.Requirements))
				for i, r := range ex.Requirements {
					reqs[i] = checkRequirement{Requirement: r.Requirement, Met: r.Met}
					if !r.Met {
						unmet++
					}
				}
				if unmet > 1 {
					continue
				}
				matched := ex.Matched
				out = append(out, checkItem{Type: "selector", Matched: &matched, Rule: rs.rule, Identity: e.Identity,
					Observed: checkObserved{Namespace: e.Namespace, Endpoint: e.Name, Policy: o.GetName(), Requirements: reqs}})
			}
		}
	}
	return out
}

type checkRuleSelector struct {
	rule     string
	selector map[string]any
}

// checkSelectors returns the endpointSelector of spec and of each specs
// entry. Rules with a nodeSelector select nodes and are skipped.
func checkSelectors(o *unstructured.Unstructured) []checkRuleSelector {
	var out []checkRuleSelector
	if es, ok, _ := unstructured.NestedMap(o.Object, "spec", "endpointSelector"); ok {
		out = append(out, checkRuleSelector{rule: "spec", selector: es})
	}
	specs, _, _ := unstructured.NestedSlice(o.Object, "specs")
	for i, s := range specs {
		if m, ok := s.(map[string]any); ok {
			if es, ok := m["endpointSelector"].(map[string]any); ok {
				out = append(out, checkRuleSelector{rule: fmt.Sprintf("specs[%d]", i), selector: es})
			}
		}
	}
	return out
}

// checkInconclusive returns the codes of the inconclusive findings in fs,
// sorted and without duplicates, split by whether `plan --accept
// inconclusive` clears them (design §16.3 item 4). It asks
// findings.ApplyConsents, which reads each code's consent from the
// catalogue, so check and plan agree: EVAL-001 to EVAL-004 are clearable,
// and any other inconclusive code (VER-001, WAVE-002) is not. It only
// reports: check applies no consent, and a cannot-evaluate result still
// exits 3.
func checkInconclusive(fs []findings.Finding) (clearable, other []string) {
	for _, f := range findings.ApplyConsents(fs, []findings.Consent{findings.ConsentInconclusive}) {
		if f.Severity != findings.Inconclusive {
			continue
		}
		if f.Consented {
			clearable = append(clearable, string(f.Code))
		} else {
			other = append(other, string(f.Code))
		}
	}
	slices.Sort(clearable)
	slices.Sort(other)
	return slices.Compact(clearable), slices.Compact(other)
}

func checkPosture(defaultDeny bool) string {
	if defaultDeny {
		return "default-deny"
	}
	return "allow-all"
}

// checkTable prints the items of a CheckResult envelope and names the
// inconclusive findings that `plan --accept inconclusive` clears (and any that
// no consent clears). Emit adds the findings.
func checkTable(env *envelope.Envelope) TableFunc {
	return func(w io.Writer) error {
		var flips, widening, bypass, selectors []checkItem
		for _, it := range env.Items {
			ci, ok := it.(checkItem)
			if !ok {
				continue
			}
			switch ci.Type {
			case "flip":
				flips = append(flips, ci)
			case "widening":
				widening = append(widening, ci)
			case "l7-bypass":
				bypass = append(bypass, ci)
			case "selector":
				selectors = append(selectors, ci)
			}
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Default-deny flips: %d\n", len(flips))
		for _, f := range flips {
			fmt.Fprintf(tw, "  %s\t%s/%s\t%s -> %s\n", f.Direction, clean(f.Observed.Namespace), clean(f.Observed.Endpoint), checkPosture(*f.Before), checkPosture(*f.After))
		}
		fmt.Fprintf(tw, "Widening, candidate allows that apply at once: %d\n", len(widening))
		for _, x := range widening {
			fmt.Fprintf(tw, "  %s\t%s/%s\tcandidate %s\n", x.Direction, clean(x.Observed.Namespace), clean(x.Observed.Endpoint), clean(x.Observed.Candidate))
		}
		fmt.Fprintf(tw, "L7 bypass, L7 filtering off during evaluation: %d\n", len(bypass))
		for _, x := range bypass {
			fmt.Fprintf(tw, "  %s\t%s/%s\t%d/%s\tcandidate %s\n", x.Direction, clean(x.Observed.Namespace), clean(x.Observed.Endpoint), x.Port, x.Protocol, clean(x.Observed.Candidate))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		clearable, other := checkInconclusive(env.Findings)
		if len(clearable) > 0 {
			fmt.Fprintf(w, "Cannot evaluate, plan --accept inconclusive clears: %s\n", strings.Join(clearable, ", "))
		}
		if len(other) > 0 {
			fmt.Fprintf(w, "Cannot evaluate, no consent clears: %s\n", strings.Join(other, ", "))
		}
		for _, s := range selectors {
			verdict := "missed"
			if *s.Matched {
				verdict = "matched"
			}
			fmt.Fprintf(w, "Selector %s %s on %s/%s: %s\n", clean(s.Observed.Policy), s.Rule, clean(s.Observed.Namespace), clean(s.Observed.Endpoint), verdict)
			for _, r := range s.Observed.Requirements {
				mark := " "
				if r.Met {
					mark = "x"
				}
				fmt.Fprintf(w, "    [%s] %s\n", mark, clean(r.Requirement))
			}
		}
		return nil
	}
}
