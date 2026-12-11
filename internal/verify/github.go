package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"
)

// GitHub reads one pull request's reviews through the GitHub REST API. It
// implements Reviews.
type GitHub struct {
	API   string // for example https://api.github.com
	Repo  string // owner/name
	PR    int
	Token string
	// HeadSHA is pull_request.head.sha from the event that started this run:
	// the commit whose merge result is checked out. PullRequest fails when the
	// pull request's head has moved since, so approvals of a newer commit
	// never count for older content. "" skips the check.
	HeadSHA string
	HTTP    *http.Client
}

const (
	maxGitHubBody  = 4 << 20
	maxEventBytes  = 25 << 20
	maxGitHubPages = 30
)

var (
	repoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	slugRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

// GitHubFromEnv builds a GitHub client from the GitHub Actions environment:
// GITHUB_EVENT_PATH (the event payload, for pull_request.number),
// GITHUB_REPOSITORY, GITHUB_API_URL and GITHUB_TOKEN. It returns nil, nil
// when the run is not for a pull request.
func GitHubFromEnv(getenv func(string) string) (*GitHub, error) {
	eventPath := getenv("GITHUB_EVENT_PATH")
	if eventPath == "" {
		return nil, nil
	}
	f, err := os.Open(eventPath)
	if err != nil {
		return nil, fmt.Errorf("GITHUB_EVENT_PATH: %w", err)
	}
	defer f.Close()
	var event struct {
		PullRequest *struct {
			Number int `json:"number"`
			Head   struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxEventBytes)).Decode(&event); err != nil {
		return nil, fmt.Errorf("GITHUB_EVENT_PATH: %w", err)
	}
	if event.PullRequest == nil || event.PullRequest.Number <= 0 {
		return nil, nil
	}
	api := getenv("GITHUB_API_URL")
	if api == "" {
		api = "https://api.github.com"
	}
	u, err := url.Parse(api)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("GITHUB_API_URL must be an https URL")
	}
	repo := getenv("GITHUB_REPOSITORY")
	if !repoRE.MatchString(repo) {
		return nil, errors.New("GITHUB_REPOSITORY must be owner/name")
	}
	token := getenv("GITHUB_TOKEN")
	if token == "" {
		return nil, errors.New("GITHUB_TOKEN is not set; verify needs it to read pull-request reviews")
	}
	return &GitHub{API: api, Repo: repo, PR: event.PullRequest.Number, Token: token,
		HeadSHA: event.PullRequest.Head.SHA, HTTP: &http.Client{Timeout: 30 * time.Second}}, nil
}

// PullRequest implements Reviews.
func (g *GitHub) PullRequest(ctx context.Context) (PullRequest, error) {
	var pr struct {
		User struct {
			Login string `json:"login"`
		} `json:"user"`
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	if err := g.get(ctx, "/repos/"+g.Repo+"/pulls/"+strconv.Itoa(g.PR), nil, &pr); err != nil {
		return PullRequest{}, err
	}
	if g.HeadSHA != "" && pr.Head.SHA != g.HeadSHA {
		return PullRequest{}, fmt.Errorf("the pull request head moved from %.12s to %.12s after this run started; the newer commit's run decides", g.HeadSHA, pr.Head.SHA)
	}
	return PullRequest{Number: g.PR, Author: pr.User.Login, HeadSHA: pr.Head.SHA}, nil
}

// Reviews implements Reviews. GitHub returns reviews in submission order.
func (g *GitHub) Reviews(ctx context.Context) ([]Review, error) {
	var out []Review
	err := g.pages(ctx, "/repos/"+g.Repo+"/pulls/"+strconv.Itoa(g.PR)+"/reviews", func(dec *json.Decoder) (int, error) {
		var page []struct {
			User *struct {
				Login string `json:"login"`
			} `json:"user"`
			State    string `json:"state"`
			CommitID string `json:"commit_id"`
		}
		if err := dec.Decode(&page); err != nil {
			return 0, err
		}
		for _, r := range page {
			if r.User != nil {
				out = append(out, Review{Login: r.User.Login, State: r.State, CommitID: r.CommitID})
			}
		}
		return len(page), nil
	})
	return out, err
}

// TeamMembers implements Reviews. "." and ".." match slugRE but are refused:
// they are path segments, and a server that cleans paths reads
// /orgs/o/teams/../members as /orgs/o/members, every member of the org.
func (g *GitHub) TeamMembers(ctx context.Context, org, team string) ([]string, error) {
	if !slugRE.MatchString(org) || !slugRE.MatchString(team) || dotSegment(org) || dotSegment(team) {
		return nil, fmt.Errorf("invalid team %q", org+"/"+team)
	}
	var out []string
	err := g.pages(ctx, "/orgs/"+org+"/teams/"+team+"/members", func(dec *json.Decoder) (int, error) {
		var page []struct {
			Login string `json:"login"`
		}
		if err := dec.Decode(&page); err != nil {
			return 0, err
		}
		for _, m := range page {
			out = append(out, m.Login)
		}
		return len(page), nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w (listing team members needs a token with organization members read access)", err)
	}
	return out, nil
}

func dotSegment(s string) bool { return s == "." || s == ".." }

// pages fetches up to maxGitHubPages pages of 100 items.
func (g *GitHub) pages(ctx context.Context, path string, decode func(*json.Decoder) (int, error)) error {
	for page := 1; page <= maxGitHubPages; page++ {
		q := url.Values{"per_page": {"100"}, "page": {strconv.Itoa(page)}}
		n := 0
		err := g.do(ctx, path, q, func(body io.Reader) error {
			var err error
			n, err = decode(json.NewDecoder(body))
			return err
		})
		if err != nil {
			return err
		}
		if n < 100 {
			return nil
		}
	}
	return fmt.Errorf("GitHub API %s: more than %d pages", path, maxGitHubPages)
}

func (g *GitHub) get(ctx context.Context, path string, q url.Values, v any) error {
	return g.do(ctx, path, q, func(body io.Reader) error { return json.NewDecoder(body).Decode(v) })
}

// do sends one GET. The token goes only to g.API. Error text never includes
// the response body.
func (g *GitHub) do(ctx context.Context, path string, q url.Values, read func(io.Reader) error) error {
	u := g.API + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "nomo")
	client := g.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub API %s: %w", path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API %s: HTTP %d", path, resp.StatusCode)
	}
	return read(io.LimitReader(resp.Body, maxGitHubBody))
}
