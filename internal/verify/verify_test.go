package verify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/gitenv"
	"github.com/nomothetes/nomothetes/internal/lint"
	"github.com/nomothetes/nomothetes/internal/manifest"
	"github.com/nomothetes/nomothetes/internal/render"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

const ws = `clusters:
- {name: prod-eu, context: prod-eu, class: prod, delivery: gitops, clusterUID: uid-prod}
gates:
  bypassApprovers: ["carol", "@org/platform"]
`

const mpPath = "nomothetes/prod-eu/shop/ciliumnetworkpolicy-api.yaml"

const specYAML = `endpointSelector: {matchLabels: {app: api}}
ingress:
- fromEndpoints: [{matchLabels: {app: web}}]
`

func indent(s, pre string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pre + l
	}
	return strings.Join(lines, "\n") + "\n"
}

// mp renders a ManagedPolicy with specYAML as resource and/or candidate.
func mp(resource, candidate bool, annotations map[string]string) string {
	s := "apiVersion: policy.nomothetes.io/v1alpha1\nkind: ManagedPolicy\nmetadata:\n  name: api\n  namespace: shop\n"
	if len(annotations) > 0 {
		b, _ := json.Marshal(annotations)
		s += "  annotations: " + string(b) + "\n"
	}
	s += "spec:\n"
	emb := "    apiVersion: cilium.io/v2\n    kind: CiliumNetworkPolicy\n    metadata: {name: api}\n    spec:\n" + indent(specYAML, "      ")
	if resource {
		s += "  resource:\n" + emb
	}
	if candidate {
		s += "  candidate:\n" + emb
	}
	return s
}

func contentHash(t *testing.T) string {
	t.Helper()
	var spec map[string]any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	h, err := render.EmbeddedHash(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "spec": spec,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func record(t *testing.T, cluster string) string {
	h := contentHash(t)
	s, err := v1alpha1.PromotionRecord{
		Labels: []string{"FirstPolicy"}, MP: "mp-uid", Generation: 4, Cluster: cluster,
		ContentHash: h, EvidenceDigest: h, StoreHead: h, By: "oidc:dave@example.com",
	}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// promotionRepo commits a candidate-only MP, then promotes it in the working tree.
func promotionRepo(t *testing.T, annotations map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = gitEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(p, s string) {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-q", "-b", "main")
	write("nomothetes.yaml", ws)
	write(mpPath, mp(false, true, nil))
	run("add", "-A")
	run("commit", "-q", "-m", "candidate")
	write(mpPath, mp(true, false, annotations))
	return dir
}

// gitEnv is the environment for a test's own git commands: no global or
// system configuration, and none of the variables that point git at another
// repository, work tree, index or object store (gitenv.RepositoryVars, the
// list nomo's own git commands drop). Those override -C, so a test run from a
// Git hook, which exports GIT_DIR and GIT_INDEX_FILE, would otherwise write to
// the outer repository. Unlike gitenv.Environ it leaves refs/replace on, so a
// test can check that a replace ref works for plain git.
func gitEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); slices.Contains(gitenv.RepositoryVars, name) {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
}

type fakeCluster struct {
	uid    string
	policy v1alpha1.PolicyObject
	err    error
	reads  int
}

func (f *fakeCluster) UID(context.Context) (string, error) { return f.uid, f.err }
func (f *fakeCluster) GetPolicy(_ context.Context, kind, ns, name string) (v1alpha1.PolicyObject, error) {
	f.reads++
	return f.policy, f.err
}

// livePolicy is the live MP before the promotion merges: the candidate holds the promoted content.
func livePolicy(t *testing.T, statusManager string, observed int64) *v1alpha1.ManagedPolicy {
	t.Helper()
	var spec map[string]any
	if err := yaml.Unmarshal([]byte(specYAML), &spec); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": map[string]any{"name": "api"}, "spec": spec})
	p := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", UID: "mp-uid", Generation: 4,
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: statusManager, Operation: metav1.ManagedFieldsOperationUpdate, Subresource: "status"}}}}
	p.Spec.Candidate = &runtime.RawExtension{Raw: b}
	p.Status.ObservedGeneration = observed
	p.Status.Conditions = []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: "Ready", ObservedGeneration: observed}}
	return p
}

func run(t *testing.T, dir string, cl *fakeCluster, rv Reviews, ev EvidenceFunc) *Result {
	t.Helper()
	res, err := Run(context.Background(), Options{
		Changed: lint.ChangedOptions{Options: lint.Options{RepoRoot: dir}, Base: "main"},
		Connect: func(_ context.Context, c workspace.Cluster) (Cluster, error) {
			if cl == nil {
				return nil, errors.New("no cluster in this test")
			}
			return cl, nil
		},
		Reviews:  rv,
		Evidence: ev,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return res
}

func cls001(t *testing.T, res *Result) findings.Finding {
	t.Helper()
	for _, f := range res.Findings {
		if f.Code == findings.CLS001 || f.Code == findings.VER001 {
			return f
		}
	}
	t.Fatalf("no CLS-001 or VER-001 in %+v", res.Findings)
	return findings.Finding{}
}

func TestPromotionWithoutRecordOrBypassFails(t *testing.T) {
	cl := &fakeCluster{uid: "uid-prod"}
	res := run(t, promotionRepo(t, nil), cl, nil, nil)
	f := cls001(t, res)
	if f.Code != findings.CLS001 || f.Consented || !strings.Contains(f.Observed.Detail, "FirstPolicy: no promotion record") {
		t.Fatalf("finding = %+v", f)
	}
	if cl.reads != 0 || res.ClusterRead {
		t.Fatal("no record means no cluster read")
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 1 {
		t.Fatal("exit must be 1")
	}
}

func TestApprovedBypassPassesTheGate(t *testing.T) {
	accepted := map[string]string{v1alpha1.AnnotationAccepted: "INC-42: restore payments egress"}
	rv := &fakeReviews{pr: PullRequest{Number: 7, Author: "alice", HeadSHA: head}, reviews: []Review{{"carol", "APPROVED", head}}}
	res := run(t, promotionRepo(t, accepted), nil, rv, nil)
	f := cls001(t, res)
	if !f.Consented || !strings.Contains(f.Observed.Detail, "FirstPolicy: accepted annotation approved by carol") {
		t.Fatalf("finding = %+v", f)
	}
	if findings.ExitCode(res.Findings, findings.FailOnBlocking) != 0 {
		t.Fatalf("an approved bypass passes; BYPASS-001 is review_required: %+v", res.Findings)
	}
}

func TestPromoterCannotApproveTheBypass(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationAccepted: "INC-42", v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	rv := &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: []Review{{"dave", "APPROVED", head}}, teams: map[string][]string{"org/platform": {"dave"}}}
	cl := &fakeCluster{uid: "uid-prod", policy: livePolicy(t, v1alpha1.FieldManagerOperator, 4)}
	f := cls001(t, run(t, promotionRepo(t, ann), cl, rv, nil))
	if f.Consented {
		t.Fatalf("dave promoted (by oidc:dave@example.com), so dave's approval must not count: %+v", f)
	}
}

func TestRecordClusterMustMatchItsDirectory(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-dev")}
	cl := &fakeCluster{uid: "uid-prod"}
	f := cls001(t, run(t, promotionRepo(t, ann), cl, nil, nil))
	if f.Consented || !strings.Contains(f.Observed.Detail, `differs from that of its directory's cluster "prod-eu"`) || cl.reads != 0 {
		t.Fatalf("finding = %+v reads = %d", f, cl.reads)
	}
}

func TestContextReachingAnotherClusterIsAnEnvironmentError(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	// The wrong cluster even holds a policy the record would match.
	cl := &fakeCluster{uid: "uid-other", policy: livePolicy(t, v1alpha1.FieldManagerOperator, 4)}
	res := run(t, promotionRepo(t, ann), cl, nil, nil)
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], `context "prod-eu" reaches a cluster`) {
		t.Fatalf("errors = %v", res.Errors)
	}
	if cl.reads != 0 || res.ClusterRead {
		t.Fatalf("the wrong cluster's policy must never be read: GetPolicy calls = %d, ClusterRead = %v", cl.reads, res.ClusterRead)
	}
}

func TestUntrustedStatusIsInconclusive(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	for name, live := range map[string]*v1alpha1.ManagedPolicy{
		"foreign manager":  livePolicy(t, "kubectl-edit", 4),
		"stale generation": livePolicy(t, v1alpha1.FieldManagerOperator, 3),
	} {
		res := run(t, promotionRepo(t, ann), &fakeCluster{uid: "uid-prod", policy: live}, nil, nil)
		f := cls001(t, res)
		if f.Code != findings.VER001 || findings.ExitCode(res.Findings, findings.FailOnBlocking) != 3 {
			t.Errorf("%s: finding = %+v", name, f)
		}
	}
}

func TestTrustedRecordStillNeedsEvidenceInM0(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	cl := &fakeCluster{uid: "uid-prod", policy: livePolicy(t, v1alpha1.FieldManagerOperator, 4)}
	res := run(t, promotionRepo(t, ann), cl, nil, nil)
	f := cls001(t, res)
	if f.Code != findings.CLS001 || f.Consented || !strings.Contains(f.Observed.Detail, "not available before milestone M2") || !res.ClusterRead {
		t.Fatalf("finding = %+v", f)
	}
	var gotGates workspace.EffectiveGateSet
	pass := func(_ v1alpha1.PolicyObject, _ v1alpha1.PromotionRecord, g workspace.EffectiveGateSet) (bool, string) {
		gotGates = g
		return true, "zero would-drops"
	}
	f = cls001(t, run(t, promotionRepo(t, ann), cl, nil, pass))
	if !f.Consented || !strings.Contains(f.Observed.Detail, "verified promotion record (zero would-drops)") {
		t.Fatalf("finding = %+v", f)
	}
	if gotGates.MinObserve.Duration != workspace.BuiltinProdMinObserve {
		t.Fatalf("the evidence function must get the gates of the cluster's class, prod: %+v", gotGates)
	}
}

func TestOnlyGateCodesAreReported(t *testing.T) {
	dir := promotionRepo(t, nil)
	// A deny-all candidate raises CNP-004 (info) in lint; verify does not report it.
	if err := os.WriteFile(filepath.Join(dir, mpPath), []byte(strings.Replace(mp(false, true, nil), "- fromEndpoints: [{matchLabels: {app: web}}]", "- {}", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	cr, err := lint.Changed(context.Background(), lint.ChangedOptions{Options: lint.Options{RepoRoot: dir}, Base: "main"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(cr.Findings, func(f findings.Finding) bool { return f.Code == findings.CNP004 }) {
		t.Fatalf("precondition: lint.Changed must report CNP-004 for this input: %+v", cr.Findings)
	}
	for _, f := range run(t, dir, nil, nil, nil).Findings {
		if f.Code == findings.CNP004 {
			t.Fatalf("CNP-004 is not a gate code: %+v", f)
		}
	}
}

// specHash is render.DesiredSpecHash of the one policy in text: the hash a
// consents entry must name.
func specHash(t *testing.T, text string) string {
	t.Helper()
	docs := manifest.Parse(mpPath, []byte(text))
	if len(docs) != 1 || docs[0].Policy == nil {
		t.Fatalf("want one policy: %+v", docs)
	}
	h, err := render.DesiredSpecHash(docs[0].Policy.PolicySpec())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// commitAll commits the working tree of dir.
func commitAll(t *testing.T, dir, msg string) {
	t.Helper()
	cmd := exec.Command("git", "-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "-am", msg)
	cmd.Env = gitEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
}

func TestConsentsMustBeBoundToTheChangedSpec(t *testing.T) {
	dir := promotionRepo(t, nil)
	commitAll(t, dir, "promote")
	// Changing an existing allow rule is Narrowing (CLS-002); no cluster is read.
	narrowed := func(ann map[string]string) string {
		return strings.Replace(mp(true, false, ann), "{app: web}", "{app: web2}", 1)
	}
	for name, c := range map[string]struct {
		consents string
		cleared  bool
	}{
		"bound to this change":          {"narrowing@" + specHash(t, narrowed(nil)), true},
		"kept for the promoted content": {"narrowing@" + specHash(t, mp(true, false, nil)), false},
		"unbound":                       {"narrowing", false},
	} {
		text := narrowed(map[string]string{v1alpha1.AnnotationConsents: c.consents})
		if err := os.WriteFile(filepath.Join(dir, mpPath), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		res := run(t, dir, nil, nil, nil)
		var f findings.Finding
		for _, g := range res.Findings {
			if g.Code == findings.CLS002 {
				f = g
			}
		}
		exit := findings.ExitCode(res.Findings, findings.FailOnBlocking)
		if f.Code == "" || f.Consented != c.cleared || (exit == 0) != c.cleared {
			t.Errorf("%s: exit %d, findings = %+v", name, exit, res.Findings)
		}
	}
}

func TestInconclusiveConsentNeverClearsVER001(t *testing.T) {
	// An inconclusive entry bound to this very spec, as nomo apply writes it
	// after plan --accept inconclusive (design §16.3 item 4).
	ann := map[string]string{
		v1alpha1.AnnotationPromotion: record(t, "uid-prod"),
		v1alpha1.AnnotationConsents:  "inconclusive@" + specHash(t, mp(true, false, nil)),
	}
	res := run(t, promotionRepo(t, ann), &fakeCluster{uid: "uid-prod", policy: livePolicy(t, "kubectl-edit", 4)}, nil, nil)
	if len(res.Changes) != 1 || !slices.Contains(lint.HonouredConsents(res.Changes[0].New), findings.ConsentInconclusive) {
		t.Fatalf("the entry is bound to this spec, so lint honours it: %+v", res.Changes)
	}
	f := cls001(t, res)
	if f.Code != findings.VER001 || f.Consented || findings.Cleared(res.Findings, findings.FailOnBlocking) ||
		findings.ExitCode(res.Findings, findings.FailOnBlocking) != 3 {
		t.Fatalf("inconclusive must never clear VER-001: %+v", res.Findings)
	}
}

// hostileManager is a field-manager name a cluster client chose, with a
// newline, a tab and a bidi override.
const hostileManager = "evil\nmanager\tx\U0000202Eroot"

// withoutObserved returns v (decoded JSON) with every "observed" member
// removed, so a test can check that a string appears nowhere else.
func withoutObserved(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if k != "observed" {
				out[k] = withoutObserved(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = withoutObserved(e)
		}
		return out
	}
	return v
}

// TestUntrustedStatusReasonIsObservedOnly checks contract rule 5 for the
// trust check: the reason checkRecord gives is fixed text, and StatusTrusted's
// reason, which names a client-chosen field manager, travels only in the
// finding's observed detail, never in its message or in Result.Errors.
func TestUntrustedStatusReasonIsObservedOnly(t *testing.T) {
	recText := record(t, "uid-prod")
	ann := map[string]string{v1alpha1.AnnotationPromotion: recText}
	cl := &fakeCluster{uid: "uid-prod", policy: livePolicy(t, hostileManager, 4)}

	docs := manifest.Parse(mpPath, []byte(mp(true, false, ann)))
	w, err := workspace.Parse([]byte(ws))
	if err != nil || len(docs) != 1 || docs[0].Policy == nil {
		t.Fatalf("setup: %v %+v", err, docs)
	}
	rec, err := v1alpha1.ParsePromotionRecord(recText)
	if err != nil {
		t.Fatal(err)
	}
	r := &runner{opts: Options{Connect: func(context.Context, workspace.Cluster) (Cluster, error) { return cl, nil }, Evidence: NoEvidenceYet},
		ws: w, res: &Result{}}
	ok, why, observed := r.checkRecord(context.Background(), lint.Change{Path: mpPath, New: docs[0].Policy}, rec)
	if ok || why != "live status is not trusted" || !strings.Contains(observed, "evil") {
		t.Fatalf("checkRecord = %v, %q, %q; want fixed text, and the manager only in the third value", ok, why, observed)
	}

	res := run(t, promotionRepo(t, ann), cl, nil, nil)
	f := cls001(t, res)
	if f.Code != findings.VER001 || strings.Contains(f.Message, "evil") ||
		!strings.Contains(f.Observed.Detail, "live status is not trusted") || !strings.Contains(f.Observed.Detail, "evil") {
		t.Fatalf("finding = %+v", f)
	}
	for _, e := range res.Errors {
		if strings.Contains(e, "evil") {
			t.Fatalf("the manager name reached Result.Errors: %q", e)
		}
	}
	b, err := json.Marshal(res.Findings)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	rest, err := json.Marshal(withoutObserved(v))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "evil") || strings.Contains(string(rest), "evil") {
		t.Fatalf("the manager name must appear only under observed:\n%s", b)
	}
}

// TestTypedNilLivePolicyDoesNotExist checks that a Cluster returning a nil
// *ManagedPolicy as a PolicyObject (a typed nil) means "does not exist",
// instead of a panic in live.GetUID().
func TestTypedNilLivePolicyDoesNotExist(t *testing.T) {
	ann := map[string]string{v1alpha1.AnnotationPromotion: record(t, "uid-prod")}
	cl := &fakeCluster{uid: "uid-prod", policy: (*v1alpha1.ManagedPolicy)(nil)}
	f := cls001(t, run(t, promotionRepo(t, ann), cl, nil, nil))
	if f.Code != findings.CLS001 || f.Consented || !strings.Contains(f.Observed.Detail, "the live policy does not exist") {
		t.Fatalf("finding = %+v", f)
	}
}
