package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func fakeGitHub(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/org/gitops/pulls/7", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"user":{"login":"alice"},"head":{"sha":"`+head+`"}}`)
	})
	mux.HandleFunc("/repos/org/gitops/pulls/7/reviews", func(w http.ResponseWriter, r *http.Request) {
		var page []map[string]any
		if r.URL.Query().Get("page") == "1" {
			for i := 0; i < 100; i++ {
				page = append(page, map[string]any{"user": map[string]any{"login": "bot"}, "state": "COMMENTED", "commit_id": head})
			}
		} else {
			page = append(page, map[string]any{"user": map[string]any{"login": "carol"}, "state": "APPROVED", "commit_id": head})
			page = append(page, map[string]any{"user": nil, "state": "APPROVED", "commit_id": head})
		}
		_ = json.NewEncoder(w).Encode(page)
	})
	mux.HandleFunc("/orgs/org/teams/platform/members", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"login":"bob"}]`)
	})
	mux.HandleFunc("/orgs/org/teams/secret/members", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"token ghs_should_not_leak"}`, http.StatusForbidden)
	})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" || r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	}))
}

func TestGitHubClient(t *testing.T) {
	srv := fakeGitHub(t)
	defer srv.Close()
	g := &GitHub{API: srv.URL, Repo: "org/gitops", PR: 7, Token: "test-token", HeadSHA: head}
	ctx := context.Background()
	pr, err := g.PullRequest(ctx)
	if err != nil || pr.Author != "alice" || pr.HeadSHA != head || pr.Number != 7 {
		t.Fatalf("PullRequest = %+v, %v", pr, err)
	}
	stale := &GitHub{API: srv.URL, Repo: "org/gitops", PR: 7, Token: "test-token", HeadSHA: strings.Repeat("2", 40)}
	if _, err := stale.PullRequest(ctx); err == nil || !strings.Contains(err.Error(), "head moved") {
		t.Fatalf("a run for an older head must not read the newer head's approvals: %v", err)
	}
	reviews, err := g.Reviews(ctx)
	if err != nil || len(reviews) != 101 || reviews[100].Login != "carol" {
		t.Fatalf("Reviews = %d, %v", len(reviews), err)
	}
	members, err := g.TeamMembers(ctx, "org", "platform")
	if err != nil || len(members) != 1 || members[0] != "bob" {
		t.Fatalf("TeamMembers = %v, %v", members, err)
	}
	_, err = g.TeamMembers(ctx, "org", "secret")
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") || strings.Contains(err.Error(), "ghs_") {
		t.Fatalf("a 403 must be reported without the response body: %v", err)
	}
	if _, err := g.TeamMembers(ctx, "org", "../x"); err == nil {
		t.Fatal("an invalid team slug must be refused")
	}
	g.Token = "wrong"
	if _, err := g.PullRequest(ctx); err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("bad token error = %v", err)
	}
}

func TestGitHubFromEnv(t *testing.T) {
	dir := t.TempDir()
	prEvent := filepath.Join(dir, "pr.json")
	pushEvent := filepath.Join(dir, "push.json")
	if err := os.WriteFile(prEvent, []byte(`{"pull_request":{"number":7,"head":{"sha":"`+head+`"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pushEvent, []byte(`{"ref":"refs/heads/main"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	full := map[string]string{"GITHUB_EVENT_PATH": prEvent, "GITHUB_REPOSITORY": "org/gitops", "GITHUB_TOKEN": "t"}

	g, err := GitHubFromEnv(env(full))
	if err != nil || g == nil || g.PR != 7 || g.API != "https://api.github.com" || g.Repo != "org/gitops" || g.HeadSHA != head {
		t.Fatalf("GitHubFromEnv = %+v, %v", g, err)
	}
	if g, err := GitHubFromEnv(env(map[string]string{})); g != nil || err != nil {
		t.Fatalf("outside Actions = %+v, %v", g, err)
	}
	if g, err := GitHubFromEnv(env(map[string]string{"GITHUB_EVENT_PATH": pushEvent})); g != nil || err != nil {
		t.Fatalf("a push event is not a pull request: %+v, %v", g, err)
	}
	for name, mutate := range map[string]func(m map[string]string){
		"http api":     func(m map[string]string) { m["GITHUB_API_URL"] = "http://api.github.com" },
		"bad repo":     func(m map[string]string) { m["GITHUB_REPOSITORY"] = "org/gitops/../x" },
		"no token":     func(m map[string]string) { delete(m, "GITHUB_TOKEN") },
		"missing file": func(m map[string]string) { m["GITHUB_EVENT_PATH"] = filepath.Join(dir, "none.json") },
	} {
		m := map[string]string{}
		for k, v := range full {
			m[k] = v
		}
		mutate(m)
		if _, err := GitHubFromEnv(env(m)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestGitHubTeamDotSegmentsRefused(t *testing.T) {
	// The handler runs on the server's goroutine and the test reads the count.
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, `[{"login":"anyone"}]`)
	}))
	defer srv.Close()
	g := &GitHub{API: srv.URL, Repo: "org/gitops", PR: 7, Token: "test-token"}
	for _, ot := range [][2]string{{"org", ".."}, {"org", "."}, {"..", "platform"}, {".", "platform"}} {
		if m, err := g.TeamMembers(context.Background(), ot[0], ot[1]); err == nil {
			t.Errorf("TeamMembers(%q, %q) = %v; a dot segment must be refused, /orgs/org/teams/../members is /orgs/org/members", ot[0], ot[1], m)
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests sent for refused teams", n)
	}
	if m, err := g.TeamMembers(context.Background(), "org", "..platform"); err != nil || len(m) != 1 {
		t.Errorf("a slug that only starts with dots is not a path segment: %v, %v", m, err)
	}
}

// eventEnv writes event as the GitHub event payload and returns a complete
// Actions environment that points at it.
func eventEnv(t *testing.T, event string) func(string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(p, []byte(event), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{"GITHUB_EVENT_PATH": p, "GITHUB_REPOSITORY": "org/gitops", "GITHUB_TOKEN": "t"}
	return func(k string) string { return m[k] }
}

// TestGitHubFromEnvNeedsAHeadSHA checks that an event without a commit SHA
// as pull_request.head.sha is refused. An empty head would match every
// review whose commit_id GitHub returns as null.
func TestGitHubFromEnvNeedsAHeadSHA(t *testing.T) {
	for name, sha := range map[string]string{
		"missing":    ``,
		"null":       `,"head":{"sha":null}`,
		"empty":      `,"head":{"sha":""}`,
		"short":      `,"head":{"sha":"1111111"}`,
		"41 chars":   `,"head":{"sha":"` + strings.Repeat("1", 41) + `"}`,
		"upper case": `,"head":{"sha":"` + strings.Repeat("A", 40) + `"}`,
		"not hex":    `,"head":{"sha":"` + strings.Repeat("g", 40) + `"}`,
	} {
		g, err := GitHubFromEnv(eventEnv(t, `{"pull_request":{"number":7`+sha+`}}`))
		if g != nil || err == nil || !strings.Contains(err.Error(), "pull_request.head.sha") {
			t.Errorf("%s: GitHubFromEnv = %+v, %v; want an error about pull_request.head.sha", name, g, err)
		}
	}
	sha256 := strings.Repeat("a", 64)
	g, err := GitHubFromEnv(eventEnv(t, `{"pull_request":{"number":7,"head":{"sha":"`+sha256+`"}}}`))
	if err != nil || g == nil || g.HeadSHA != sha256 {
		t.Fatalf("a SHA-256 repository's head must be accepted: %+v, %v", g, err)
	}
}

// TestGitHubFromEnvRefusesDotSegments checks that "." and ".." are refused as
// the owner or the name: a server that cleans paths would read
// /repos/org/../pulls/7 as another resource.
func TestGitHubFromEnvRefusesDotSegments(t *testing.T) {
	event := `{"pull_request":{"number":7,"head":{"sha":"` + head + `"}}}`
	for _, repo := range []string{"org/..", "org/.", "../gitops", "./gitops", "../.."} {
		base := eventEnv(t, event)
		env := func(k string) string {
			if k == "GITHUB_REPOSITORY" {
				return repo
			}
			return base(k)
		}
		if g, err := GitHubFromEnv(env); g != nil || err == nil || !strings.Contains(err.Error(), "GITHUB_REPOSITORY") {
			t.Errorf("%s: GitHubFromEnv = %+v, %v; want a GITHUB_REPOSITORY error", repo, g, err)
		}
	}
	base := eventEnv(t, event)
	env := func(k string) string {
		if k == "GITHUB_REPOSITORY" {
			return "org/..gitops"
		}
		return base(k)
	}
	if g, err := GitHubFromEnv(env); err != nil || g.Repo != "org/..gitops" {
		t.Fatalf("a name that only starts with dots is not a path segment: %+v, %v", g, err)
	}
}

// serve returns a GitHub client for a server that answers every request with body.
func serve(t *testing.T, body string) *GitHub {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return &GitHub{API: srv.URL, Repo: "org/gitops", PR: 7, Token: "test-token"}
}

// TestGitHubPullRequestNeedsAHeadSHA checks that an API response whose
// head.sha is missing, null, empty or not a commit SHA is refused, also when
// the client has no event head to compare with.
func TestGitHubPullRequestNeedsAHeadSHA(t *testing.T) {
	for name, body := range map[string]string{
		"missing head": `{"user":{"login":"alice"}}`,
		"null sha":     `{"user":{"login":"alice"},"head":{"sha":null}}`,
		"empty sha":    `{"user":{"login":"alice"},"head":{"sha":""}}`,
		"short sha":    `{"user":{"login":"alice"},"head":{"sha":"1111111"}}`,
	} {
		for _, eventHead := range []string{"", head} {
			g := serve(t, body)
			g.HeadSHA = eventHead
			if pr, err := g.PullRequest(context.Background()); err == nil || !strings.Contains(err.Error(), "head.sha") {
				t.Errorf("%s (event head %q): PullRequest = %+v, %v; want a head.sha error", name, eventHead, pr, err)
			}
		}
	}
}

// TestGitHubNullCommitIDNeverApproves checks that a review whose commit_id
// is null (its commit was garbage-collected after a force-push) decodes to
// "" and never counts as an approval of the head.
func TestGitHubNullCommitIDNeverApproves(t *testing.T) {
	g := serve(t, `[{"user":{"login":"carol"},"state":"APPROVED","commit_id":null}]`)
	reviews, err := g.Reviews(context.Background())
	if err != nil || len(reviews) != 1 || reviews[0].CommitID != "" {
		t.Fatalf("Reviews = %+v, %v", reviews, err)
	}
	for _, h := range []string{head, ""} {
		if got := approvedOn(reviews, h); len(got) != 0 {
			t.Errorf("head %q: approvedOn = %v; a review with a null commit_id approves nothing", h, got)
		}
	}
}

// TestGitHubDecodeErrorsNamePath checks that a body that does not decode is
// reported like a transport error, with the API path, and that a body cut at
// the size cap says it was truncated.
func TestGitHubDecodeErrorsNamePath(t *testing.T) {
	ctx := context.Background()
	if _, err := serve(t, `not json`).PullRequest(ctx); err == nil || !strings.HasPrefix(err.Error(), "GitHub API /repos/org/gitops/pulls/7: ") {
		t.Errorf("a decode error must name the API path: %v", err)
	}
	if _, err := serve(t, `{"x":1}`).Reviews(ctx); err == nil || !strings.HasPrefix(err.Error(), "GitHub API /repos/org/gitops/pulls/7/reviews: ") {
		t.Errorf("a decode error on a page must name the API path: %v", err)
	}
	big := `{"user":{"login":"` + strings.Repeat("a", maxGitHubBody) + `"},"head":{"sha":"` + head + `"}}`
	_, err := serve(t, big).PullRequest(ctx)
	if err == nil || !strings.HasPrefix(err.Error(), "GitHub API /repos/org/gitops/pulls/7: ") || !strings.Contains(err.Error(), "truncated") {
		t.Errorf("a body over the cap must say it was truncated: %v", err)
	}
}
