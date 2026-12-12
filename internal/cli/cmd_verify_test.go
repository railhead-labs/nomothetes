package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/envelope"
	"github.com/nomothetes/nomothetes/internal/exitcode"
	"github.com/nomothetes/nomothetes/internal/render"
)

// withEnv replaces getenv for one test.
func withEnv(t *testing.T, m map[string]string) {
	t.Helper()
	old := getenv
	getenv = func(k string) string { return m[k] }
	t.Cleanup(func() { getenv = old })
}

func TestVerifyNeedsChanged(t *testing.T) {
	for _, args := range [][]string{{"verify", "-o", "json"}, {"verify", "--changed=-x", "-o", "json"}} {
		if code, _, _ := execute(args...); code != exitcode.Usage {
			t.Errorf("%v: code = %d, want 2", args, code)
		}
	}
}

func TestVerifyBlocksUnshadowedPromotion(t *testing.T) {
	withEnv(t, map[string]string{})
	dir := cliRepo(t, `{"policy.nomothetes.io/accepted": "INC-42"}`)
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || env.Kind != "VerifyResult" {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	found := false
	for _, f := range env.Findings {
		if f.Code == "CLS-001" && !f.Consented && strings.Contains(f.Observed.Detail, "not running for a pull request") {
			found = true
		}
	}
	if !found {
		t.Fatalf("findings = %+v", env.Findings)
	}
}

func TestVerifyRejectsARecordForOtherContent(t *testing.T) {
	withEnv(t, map[string]string{})
	h := "sha256:" + strings.Repeat("a", 64)
	rec := `{"policy.nomothetes.io/promotion": "{\"labels\":[\"FirstPolicy\"],\"mp\":\"u\",\"generation\":1,\"cluster\":\"u1\",\"contentHash\":\"` + h + `\",\"evidenceDigest\":\"` + h + `\",\"storeHead\":\"` + h + `\",\"consents\":[],\"by\":\"dave\"}"}`
	dir := cliRepo(t, rec)
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking {
		t.Fatalf("code=%d env=%+v", code, env)
	}
	for _, f := range env.Findings {
		if f.Code == "CLS-001" && strings.Contains(f.Observed.Detail, "contentHash does not match") {
			return
		}
	}
	t.Fatalf("a record for other content must be rejected before any cluster read: %+v", env.Findings)
}

// recordFor returns a promotion annotation for cliMP's resource on cluster u1.
func recordFor(t *testing.T) string {
	t.Helper()
	h, err := render.EmbeddedHash(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
		"spec": map[string]any{
			"endpointSelector": map[string]any{"matchLabels": map[string]any{"app": "api"}},
			"ingress":          []any{map[string]any{"fromEndpoints": []any{map[string]any{"matchLabels": map[string]any{"app": "web"}}}}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := v1alpha1.PromotionRecord{MP: "u", Generation: 1, Cluster: "u1", ContentHash: h, EvidenceDigest: h, StoreHead: h, By: "dave"}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]string{v1alpha1.AnnotationPromotion: rec})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestVerifyUnreachableClusterIsReported(t *testing.T) {
	withEnv(t, map[string]string{})
	dir := cliRepo(t, recordFor(t))
	kubeconfig := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(kubeconfig, []byte("apiVersion: v1\nkind: Config\nclusters: []\ncontexts: []\nusers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "--kubeconfig", kubeconfig, "-o", "json")
	env := decode(t, out)
	if code != exitcode.Blocking || len(env.Observed.ServerMessages) != 1 || !strings.Contains(env.Observed.ServerMessages[0], `context "kind-nomo" not found`) {
		t.Fatalf("code=%d env=%+v", code, env)
	}
}

func TestVerifyGitHubEnvironmentErrors(t *testing.T) {
	event := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(event, []byte(`{"pull_request":{"number":3}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withEnv(t, map[string]string{"GITHUB_EVENT_PATH": event, "GITHUB_REPOSITORY": "org/gitops"})
	dir := cliRepo(t, "")
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	if code != exitcode.Environment || !strings.Contains(out, "GITHUB_TOKEN is not set") {
		t.Fatalf("code=%d out=%s", code, out)
	}
}

func TestVerifyEventWithoutHeadSHAIsAnEnvironmentError(t *testing.T) {
	event := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(event, []byte(`{"pull_request":{"number":3}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	withEnv(t, map[string]string{"GITHUB_EVENT_PATH": event, "GITHUB_REPOSITORY": "org/gitops", "GITHUB_TOKEN": "t"})
	dir := cliRepo(t, "")
	code, out, _ := execute("verify", "--changed", "main", "--repo-root", dir, "-o", "json")
	if code != exitcode.Environment || !strings.Contains(out, "pull_request.head.sha") {
		t.Fatalf("an event without a head SHA must exit 4: code=%d out=%s", code, out)
	}
}

// verifyEnvelope is the part of a VerifyResult these tests read.
type verifyEnvelope struct {
	ExitCode int  `json:"exitCode"`
	Complete bool `json:"complete"`
	Findings []struct {
		Code     string `json:"code"`
		Message  string `json:"message"`
		Observed struct {
			File   string `json:"file"`
			Detail string `json:"detail"`
		} `json:"observed"`
	} `json:"findings"`
	Observed struct {
		ServerMessages []string `json:"serverMessages"`
	} `json:"observed"`
}

func decodeVerify(t *testing.T, out string) verifyEnvelope {
	t.Helper()
	var env verifyEnvelope
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	return env
}

// executeWithKube runs nomo with App.NewKube replaced.
func executeWithKube(newKube func(string) (*Kube, error), args ...string) (int, string) {
	var out bytes.Buffer
	a := NewApp(strings.NewReader(""), &out, io.Discard)
	a.NewKube = newKube
	root := NewRootCommand(a)
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(io.Discard)
	return exitcode.Code(root.ExecuteContext(context.Background())), out.String()
}

// getClient is a client.Client whose Get returns obj, or NotFound when obj
// is nil. verify calls nothing else.
type getClient struct {
	client.Client
	obj *v1alpha1.ManagedPolicy
}

func (c getClient) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	if c.obj == nil {
		return apierrors.NewNotFound(schema.GroupResource{Group: v1alpha1.GroupVersion.Group, Resource: "managedpolicies"}, key.Name)
	}
	c.obj.DeepCopyInto(obj.(*v1alpha1.ManagedPolicy))
	return nil
}

// fakeKube is a Kube for context kind-nomo whose kube-system namespace has
// uid, and whose only ManagedPolicy is live (nil: none).
func fakeKube(uid string, live *v1alpha1.ManagedPolicy) *Kube {
	cs := kubefake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", UID: types.UID(uid)}})
	return &Kube{Context: "kind-nomo", Client: getClient{obj: live}, Clientset: cs, Warnings: &WarningCollector{}}
}

// cliLive is the live ManagedPolicy recordFor names (uid u, generation 1,
// the promoted content as candidate), with its status written by manager.
func cliLive(manager string) *v1alpha1.ManagedPolicy {
	p := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", UID: "u", Generation: 1,
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: manager, Operation: metav1.ManagedFieldsOperationUpdate, Subresource: "status"}}}}
	p.Spec.Candidate = &runtime.RawExtension{Raw: []byte(`{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","metadata":{"name":"api"},` +
		`"spec":{"endpointSelector":{"matchLabels":{"app":"api"}},"ingress":[{"fromEndpoints":[{"matchLabels":{"app":"web"}}]}]}}`)}
	p.Status.ObservedGeneration = 1
	p.Status.Conditions = []metav1.Condition{{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonReady, ObservedGeneration: 1}}
	return p
}

// TestVerifyIncompleteWhenACheckDidNotRun checks that complete is false
// whenever a check did not run (an environment error or VER-001), whatever
// the exit code, and true otherwise.
func TestVerifyIncompleteWhenACheckDidNotRun(t *testing.T) {
	withEnv(t, map[string]string{})
	promoted := cliRepo(t, recordFor(t))
	for name, c := range map[string]struct {
		dir      string
		kube     *Kube
		code     int
		complete bool
	}{
		"environment error, blocking exit": {promoted, fakeKube("another-uid", nil), exitcode.Blocking, false},
		"VER-001":                          {promoted, fakeKube("u1", cliLive("kubectl-edit")), exitcode.Inconclusive, false},
		"every check ran":                  {cliRepo(t, `{"policy.nomothetes.io/accepted": "INC-42"}`), nil, exitcode.Blocking, true},
	} {
		code, out := executeWithKube(func(string) (*Kube, error) {
			if c.kube == nil {
				return nil, errors.New("no cluster in this test")
			}
			return c.kube, nil
		}, "verify", "--changed", "main", "--repo-root", c.dir, "-o", "json")
		if env := decodeVerify(t, out); code != c.code || env.Complete != c.complete {
			t.Errorf("%s: code=%d complete=%v, want %d %v\n%s", name, code, env.Complete, c.code, c.complete, out)
		}
	}
}

// twoPromotions is cliRepo with a second promoted policy, web, on the same
// cluster and so on the same context.
func twoPromotions(t *testing.T) string {
	t.Helper()
	dir := cliRepo(t, recordFor(t))
	web := strings.NewReplacer("  name: api\n", "  name: web\n", "metadata: {name: api}", "metadata: {name: web}").Replace(cliMP("resource", recordFor(t)))
	if err := os.WriteFile(filepath.Join(dir, "nomothetes", "dev-us", "shop", "ciliumnetworkpolicy-web.yaml"), []byte(web), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestVerifyBuildsEachContextOnce checks that verify builds one Kube per
// context for the whole run, keeps a failure too, and reports it once.
func TestVerifyBuildsEachContextOnce(t *testing.T) {
	withEnv(t, map[string]string{})
	calls := map[string]int{}
	code, out := executeWithKube(func(ctx string) (*Kube, error) {
		calls[ctx]++
		return nil, errors.New("no route to the cluster")
	}, "verify", "--changed", "main", "--repo-root", twoPromotions(t), "-o", "json")
	env := decodeVerify(t, out)
	cls := 0
	for _, f := range env.Findings {
		if f.Code == "CLS-001" && strings.Contains(f.Observed.Detail, "could not be checked") {
			cls++
		}
	}
	if code != exitcode.Blocking || cls != 2 || len(calls) != 1 || calls["kind-nomo"] != 1 {
		t.Fatalf("want one build of kind-nomo for two changes: code=%d calls=%v\n%s", code, calls, out)
	}
	if len(env.Observed.ServerMessages) != 1 || !strings.Contains(env.Observed.ServerMessages[0], "no route to the cluster") {
		t.Fatalf("the context's error must be reported once: %q", env.Observed.ServerMessages)
	}

	k := fakeKube("u1", nil)
	builds := 0
	code, out = executeWithKube(func(string) (*Kube, error) {
		builds++
		k.Warnings.HandleWarningHeaderWithContext(context.Background(), 299, "", fmt.Sprintf("warning from build %d", builds))
		return k, nil
	}, "verify", "--changed", "main", "--repo-root", twoPromotions(t), "-o", "json")
	env = decodeVerify(t, out)
	if code != exitcode.Blocking || builds != 1 || len(env.Observed.ServerMessages) != 1 || env.Observed.ServerMessages[0] != "warning from build 1" {
		t.Fatalf("a Kube built once must still have its warnings drained: code=%d builds=%d messages=%q", code, builds, env.Observed.ServerMessages)
	}
}

// TestVerifyErrorsComeBeforeWarnings checks that environment errors, which
// explain an exit 4, go into serverMessages before API warnings: the
// envelope keeps only MaxServerMessages, and truncation drops the last first.
func TestVerifyErrorsComeBeforeWarnings(t *testing.T) {
	withEnv(t, map[string]string{})
	k := fakeKube("another-uid", nil)
	for i := 0; i < envelope.MaxServerMessages+10; i++ {
		k.Warnings.HandleWarningHeaderWithContext(context.Background(), 299, "", fmt.Sprintf("warning %d", i))
	}
	_, out := executeWithKube(func(string) (*Kube, error) { return k, nil },
		"verify", "--changed", "main", "--repo-root", cliRepo(t, recordFor(t)), "-o", "json")
	msgs := decodeVerify(t, out).Observed.ServerMessages
	if len(msgs) != envelope.MaxServerMessages || !strings.Contains(msgs[0], "reaches a cluster whose kube-system uid") || msgs[1] != "warning 0" {
		t.Fatalf("the error must come first: %q", msgs)
	}
}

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

// TestVerifyUntrustedTextOnlyUnderObserved checks contract rule 5 end to
// end: a field-manager name a cluster client chose (newline, tab, bidi
// override) and the text of an environment error reach the envelope only
// under an observed object (the finding's detail, observed.serverMessages).
func TestVerifyUntrustedTextOnlyUnderObserved(t *testing.T) {
	withEnv(t, map[string]string{})
	dir := cliRepo(t, recordFor(t))
	for name, newKube := range map[string]func(string) (*Kube, error){
		"field manager": func(string) (*Kube, error) {
			return fakeKube("u1", cliLive("evil\nmanager\tx\U0000202Eroot")), nil
		},
		"environment error": func(string) (*Kube, error) {
			return nil, errors.New("evil\nserver\tsays\U0000202Eno")
		},
	} {
		_, out := executeWithKube(newKube, "verify", "--changed", "main", "--repo-root", dir, "-o", "json")
		var v any
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("%s: not JSON: %v\n%s", name, err, out)
		}
		rest, err := json.Marshal(withoutObserved(v))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "evil") || strings.Contains(string(rest), "evil") {
			t.Errorf("%s: the untrusted text must appear, and only under observed:\n%s", name, out)
		}
	}
}

// fakeGitHubAPI serves pull request 7 of org/gitops over TLS, with head and
// one review per login in approvals (APPROVED on head), and points the
// default HTTP transport, which verify's GitHub client uses, at its
// certificate for the rest of the test. It returns the Actions environment.
func fakeGitHubAPI(t *testing.T, head string, approvals ...string) map[string]string {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/org/gitops/pulls/7":
			fmt.Fprint(w, `{"user":{"login":"alice"},"head":{"sha":"`+head+`"}}`)
		case "/repos/org/gitops/pulls/7/reviews":
			reviews := []map[string]any{}
			for _, login := range approvals {
				reviews = append(reviews, map[string]any{"user": map[string]any{"login": login}, "state": "APPROVED", "commit_id": head})
			}
			_ = json.NewEncoder(w).Encode(reviews)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	old := http.DefaultTransport
	http.DefaultTransport = srv.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = old })
	event := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(event, []byte(`{"pull_request":{"number":7,"head":{"sha":"`+head+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"GITHUB_EVENT_PATH": event, "GITHUB_REPOSITORY": "org/gitops", "GITHUB_API_URL": srv.URL, "GITHUB_TOKEN": "t"}
}

// TestVerifyEnvironmentErrorWithoutBlockingFinding covers the branch where
// res.Errors is not empty and the findings do not block: the cluster is
// unreachable, so the promotion record cannot be checked, but carol's
// approved bypass clears CLS-001. The run exits 4 with complete false. When
// no approval counts, CLS-001 blocks: exit 1, still with complete false.
func TestVerifyEnvironmentErrorWithoutBlockingFinding(t *testing.T) {
	head := strings.Repeat("1", 40)
	var ann map[string]string
	if err := json.Unmarshal([]byte(recordFor(t)), &ann); err != nil {
		t.Fatal(err)
	}
	ann[v1alpha1.AnnotationAccepted] = "INC-42"
	b, err := json.Marshal(ann)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		approvals []string
		code      int
		approved  bool
	}{
		"bypass approved, no blocking finding": {[]string{"carol"}, exitcode.Environment, true},
		"no approval, CLS-001 blocks":          {[]string{"mallory"}, exitcode.Blocking, false},
	} {
		withEnv(t, fakeGitHubAPI(t, head, c.approvals...))
		code, out := executeWithKube(func(string) (*Kube, error) {
			return nil, errors.New("no route to the cluster")
		}, "verify", "--changed", "main", "--repo-root", cliRepo(t, string(b)), "-o", "json")
		env := decodeVerify(t, out)
		if code != c.code || env.ExitCode != c.code || env.Complete {
			t.Errorf("%s: code=%d exitCode=%d complete=%v, want %d and complete false\n%s", name, code, env.ExitCode, env.Complete, c.code, out)
		}
		if len(env.Observed.ServerMessages) != 1 || !strings.Contains(env.Observed.ServerMessages[0], "no route to the cluster") {
			t.Errorf("%s: the environment error must be reported: %q", name, env.Observed.ServerMessages)
		}
		found, approved := false, false
		for _, f := range env.Findings {
			if f.Code == "CLS-001" {
				found, approved = true, strings.Contains(f.Observed.Detail, "approved by carol")
			}
		}
		if !found || approved != c.approved {
			t.Errorf("%s: CLS-001 found=%v approved by carol=%v, want approved=%v\n%s", name, found, approved, c.approved, out)
		}
	}
}
