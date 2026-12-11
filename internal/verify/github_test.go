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
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		fmt.Fprint(w, `[{"login":"anyone"}]`)
	}))
	defer srv.Close()
	g := &GitHub{API: srv.URL, Repo: "org/gitops", PR: 7, Token: "test-token"}
	for _, ot := range [][2]string{{"org", ".."}, {"org", "."}, {"..", "platform"}, {".", "platform"}} {
		if m, err := g.TeamMembers(context.Background(), ot[0], ot[1]); err == nil {
			t.Errorf("TeamMembers(%q, %q) = %v; a dot segment must be refused, /orgs/org/teams/../members is /orgs/org/members", ot[0], ot[1], m)
		}
	}
	if requests != 0 {
		t.Errorf("%d requests sent for refused teams", requests)
	}
	if m, err := g.TeamMembers(context.Background(), "org", "..platform"); err != nil || len(m) != 1 {
		t.Errorf("a slug that only starts with dots is not a path segment: %v, %v", m, err)
	}
}
