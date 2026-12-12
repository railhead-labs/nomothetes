package verify

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

const head = "1111111111111111111111111111111111111111"

type fakeReviews struct {
	pr      PullRequest
	reviews []Review
	teams   map[string][]string
	err     error
	calls   int
}

func (f *fakeReviews) PullRequest(context.Context) (PullRequest, error) {
	f.calls++
	return f.pr, f.err
}
func (f *fakeReviews) Reviews(context.Context) ([]Review, error) { return f.reviews, f.err }
func (f *fakeReviews) TeamMembers(_ context.Context, org, team string) ([]string, error) {
	m, ok := f.teams[org+"/"+team]
	if !ok {
		return nil, errors.New("HTTP 404")
	}
	return m, nil
}

func acceptedPolicy(text string) *v1alpha1.ManagedPolicy {
	return &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop",
		Annotations: map[string]string{v1alpha1.AnnotationAccepted: text}}}
}

func TestBypassApprovals(t *testing.T) {
	pr := PullRequest{Number: 7, Author: "alice", HeadSHA: head}
	cases := []struct {
		name    string
		reviews []Review
		by      string
		want    bool
		detail  string
	}{
		{"user approver on head", []Review{{"carol", "APPROVED", head}}, "", true, "approved by carol"},
		{"team approver on head", []Review{{"Bob", "APPROVED", head}}, "", true, "approved by bob (team org/platform)"},
		{"author cannot approve", []Review{{"alice", "APPROVED", head}}, "", false, "no approving review"},
		{"promoter cannot approve", []Review{{"carol", "APPROVED", head}}, "oidc:carol@example.com", false, "no approving review"},
		{"stale approval", []Review{{"carol", "APPROVED", strings.Repeat("0", 40)}}, "", false, "on head 111111111111"},
		{"changes requested later", []Review{{"carol", "APPROVED", head}, {"carol", "CHANGES_REQUESTED", head}}, "", false, "no approving review"},
		{"dismissed later", []Review{{"carol", "APPROVED", head}, {"carol", "DISMISSED", head}}, "", false, "no approving review"},
		{"comment does not undo", []Review{{"carol", "APPROVED", head}, {"carol", "COMMENTED", head}}, "", true, "approved by carol"},
		{"not an approver", []Review{{"mallory", "APPROVED", head}}, "", false, "no approving review"},
	}
	for _, c := range cases {
		b := &bypass{approvers: []string{"carol", "@org/platform"}, reviews: &fakeReviews{pr: pr, reviews: c.reviews, teams: map[string][]string{"org/platform": {"bob"}}}}
		ok, why := b.check(context.Background(), acceptedPolicy("INC-42"), c.by)
		if ok != c.want || !strings.Contains(why, c.detail) {
			t.Errorf("%s: check = %v, %q", c.name, ok, why)
		}
	}
}

func TestBypassRefusals(t *testing.T) {
	ctx := context.Background()
	rv := &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: []Review{{"carol", "APPROVED", head}}}
	cases := []struct {
		name string
		b    *bypass
		p    *v1alpha1.ManagedPolicy
		want string
	}{
		{"empty text", &bypass{approvers: []string{"carol"}, reviews: rv}, acceptedPolicy("  "), "empty or longer than 1024 bytes"},
		{"long text", &bypass{approvers: []string{"carol"}, reviews: rv}, acceptedPolicy(strings.Repeat("x", 1025)), "empty or longer than 1024 bytes"},
		{"no approvers", &bypass{reviews: rv}, acceptedPolicy("INC-42"), "gates.bypassApprovers is empty"},
		{"no pull request", &bypass{approvers: []string{"carol"}}, acceptedPolicy("INC-42"), "not running for a pull request"},
	}
	for _, c := range cases {
		if ok, why := c.b.check(ctx, c.p, ""); ok || !strings.Contains(why, c.want) {
			t.Errorf("%s: check = %v, %q", c.name, ok, why)
		}
	}
}

func TestBypassEnvironmentErrors(t *testing.T) {
	ctx := context.Background()
	failing := &fakeReviews{err: errors.New("HTTP 403")}
	b := &bypass{approvers: []string{"carol"}, reviews: failing}
	for i := 0; i < 2; i++ {
		if ok, why := b.check(ctx, acceptedPolicy("INC-42"), ""); ok || !strings.Contains(why, "could not be read") {
			t.Fatalf("check = %v, %q", ok, why)
		}
	}
	if failing.calls != 1 || len(b.errors) != 1 || !strings.Contains(b.errors[0], "HTTP 403") {
		t.Fatalf("reviews must be read once and the error recorded once: calls=%d errors=%v", failing.calls, b.errors)
	}
	b = &bypass{approvers: []string{"@org/missing"}, reviews: &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: []Review{{"bob", "APPROVED", head}}}}
	if ok, why := b.check(ctx, acceptedPolicy("INC-42"), ""); ok || !strings.Contains(why, "team org/missing could not be read") || len(b.errors) != 1 {
		t.Fatalf("an unreadable team must not count: %v, %q, %v", ok, why, b.errors)
	}
}

func TestSplitApprovers(t *testing.T) {
	users, teams := splitApprovers([]string{"@Org/Platform", "carol", "@Dave", " ", ""})
	if strings.Join(users, ",") != "carol,dave" || strings.Join(teams, ",") != "org/platform" {
		t.Fatalf("users=%v teams=%v", users, teams)
	}
}

func TestMatchesPromoter(t *testing.T) {
	for _, c := range []struct {
		login, by string
		want      bool
	}{
		{"dave", "oidc:dave@example.com", true},
		{"Dave", "dave", true},
		{"dave", "system:serviceaccount:ci:dave", true},
		{"dave", "david@example.com", false},
		{"dave", "", false},
	} {
		if got := matchesPromoter(c.login, c.by); got != c.want {
			t.Errorf("matchesPromoter(%q, %q) = %v", c.login, c.by, got)
		}
	}
}

// countingTeams counts TeamMembers calls.
type countingTeams struct {
	*fakeReviews
	teamCalls int
}

func (c *countingTeams) TeamMembers(ctx context.Context, org, team string) ([]string, error) {
	c.teamCalls++
	return c.fakeReviews.TeamMembers(ctx, org, team)
}

func TestBypassUnreadableTeamReadOnce(t *testing.T) {
	ctx := context.Background()
	rv := &countingTeams{fakeReviews: &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: []Review{{"bob", "APPROVED", head}}}}
	b := &bypass{approvers: []string{"@org/missing"}, reviews: rv}
	for i := 0; i < 2; i++ {
		if ok, why := b.check(ctx, acceptedPolicy("INC-42"), ""); ok || !strings.Contains(why, "team org/missing could not be read") {
			t.Fatalf("check %d = %v, %q", i, ok, why)
		}
	}
	if rv.teamCalls != 1 || len(b.errors) != 1 {
		t.Fatalf("an unreadable team must be read once and its error recorded once: calls=%d errors=%v", rv.teamCalls, b.errors)
	}
}

// TestBypassOrderDoesNotMatter checks every order of the approvers and of
// the reviews: a valid approval passes, and the same errors are recorded,
// whoever approved first and wherever an unreadable team sits.
func TestBypassOrderDoesNotMatter(t *testing.T) {
	ctx := context.Background()
	teams := map[string][]string{"org/platform": {"bob"}}
	cases := []struct {
		name      string
		approvers []string
		reviews   []Review
		detail    string
		errs      int
	}{
		{"user approver and another reviewer", []string{"carol", "@org/broken"},
			[]Review{{"mallory", "APPROVED", head}, {"carol", "APPROVED", head}}, "approved by carol", 0},
		{"team approver and an unreadable team", []string{"@org/broken", "@org/platform"},
			[]Review{{"mallory", "APPROVED", head}, {"bob", "APPROVED", head}}, "approved by bob (team org/platform)", 1},
	}
	for _, c := range cases {
		for _, approvers := range [][]string{c.approvers, reversed(c.approvers)} {
			for _, reviews := range [][]Review{c.reviews, reversed(c.reviews)} {
				b := &bypass{approvers: approvers, reviews: &fakeReviews{pr: PullRequest{Author: "alice", HeadSHA: head}, reviews: reviews, teams: teams}}
				ok, why := b.check(ctx, acceptedPolicy("INC-42"), "")
				if !ok || !strings.Contains(why, c.detail) || len(b.errors) != c.errs {
					t.Errorf("%s: approvers %v, reviews %v: check = %v, %q, errors %v", c.name, approvers, reviews, ok, why, b.errors)
				}
			}
		}
	}
}

func reversed[T any](s []T) []T {
	s = slices.Clone(s)
	slices.Reverse(s)
	return s
}

// TestApprovalNeedsACommitAndAHead checks that approvedOn counts only an
// approval whose commit_id is the head, and that the head is a commit SHA:
// an empty commit_id (null in the API) never matches, not even an empty head.
func TestApprovalNeedsACommitAndAHead(t *testing.T) {
	sha256 := strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		reviews []Review
		head    string
	}{
		"null commit_id, valid head":               {[]Review{{"carol", "APPROVED", ""}}, head},
		"null commit_id, empty head":               {[]Review{{"carol", "APPROVED", ""}}, ""},
		"short head":                               {[]Review{{"carol", "APPROVED", "1111111"}}, "1111111"},
		"upper-case head":                          {[]Review{{"carol", "APPROVED", strings.Repeat("A", 40)}}, strings.Repeat("A", 40)},
		"null commit_id after an approval of head": {[]Review{{"carol", "APPROVED", head}, {"carol", "APPROVED", ""}}, head},
	} {
		if got := approvedOn(c.reviews, c.head); len(got) != 0 {
			t.Errorf("%s: approvedOn = %v, want none", name, got)
		}
	}
	if got := approvedOn([]Review{{"Carol", "APPROVED", sha256}}, sha256); len(got) != 1 || got[0] != "carol" {
		t.Errorf("a SHA-256 head must be matched: %v", got)
	}
	// Through check: a pull request whose head is empty, with an approval
	// whose commit_id is null, is not approved.
	b := &bypass{approvers: []string{"carol"}, reviews: &fakeReviews{pr: PullRequest{Author: "alice"}, reviews: []Review{{"carol", "APPROVED", ""}}}}
	if ok, why := b.check(context.Background(), acceptedPolicy("INC-42"), ""); ok {
		t.Fatalf("an empty head must not match a null commit_id: %q", why)
	}
}
