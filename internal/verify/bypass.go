package verify

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// PullRequest is the pull request verify runs for.
type PullRequest struct {
	Number  int
	Author  string // GitHub login of the author
	HeadSHA string // current head commit
}

// Review is one submitted pull-request review, in submission order.
type Review struct {
	Login    string
	State    string // APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED or PENDING
	CommitID string // the head commit the review was submitted on
}

// Reviews reads the pull request and its reviews. GitHub implements it.
type Reviews interface {
	PullRequest(ctx context.Context) (PullRequest, error)
	Reviews(ctx context.Context) ([]Review, error)
	// TeamMembers lists the logins of org/team. It needs a token that can
	// read the organization's members.
	TeamMembers(ctx context.Context, org, team string) ([]string, error)
}

// bypass decides whether `accepted` annotations are approved. One serves a
// whole run, so reviews and team members are read at most once.
type bypass struct {
	approvers []string // gates.bypassApprovers from BASE
	reviews   Reviews  // nil outside a pull request
	loaded    bool
	pr        PullRequest
	approved  []string // lowercase logins whose latest decisive review approves the head
	loadErr   error
	teams     map[string][]string
	teamErrs  map[string]error // teams that could not be read, so each is tried once
	errors    []string         // environment problems, for Result.Errors
}

// check decides whether p's accepted annotation is approved: by a
// gates.bypassApprovers member, on the current head commit, who is neither
// the pull request's author nor the promoter `by` (may be "").
func (b *bypass) check(ctx context.Context, p v1alpha1.PolicyObject, by string) (bool, string) {
	raw := p.GetAnnotations()[v1alpha1.AnnotationAccepted]
	switch {
	case strings.TrimSpace(raw) == "" || len(raw) > v1alpha1.MaxAcceptedLength:
		return false, fmt.Sprintf("the accepted annotation is empty or longer than %d bytes", v1alpha1.MaxAcceptedLength)
	case len(b.approvers) == 0:
		return false, "the accepted annotation is not honoured: gates.bypassApprovers is empty at BASE"
	case b.reviews == nil:
		return false, "the accepted annotation cannot be checked: verify is not running for a pull request"
	}
	b.load(ctx)
	if b.loadErr != nil {
		return false, "the accepted annotation cannot be checked: pull-request reviews could not be read"
	}
	// Neither the decision nor the errors recorded depend on the order of the
	// reviews or of gates.bypassApprovers: every approving login is checked
	// against the user approvers first, and only then, if a login is left,
	// every team is read before any is matched. An unreadable team refuses
	// only when no other entry approves.
	users, teams := splitApprovers(b.approvers)
	var others []string
	for _, login := range b.approved {
		if strings.EqualFold(login, b.pr.Author) || matchesPromoter(login, by) {
			continue
		}
		if slices.Contains(users, login) {
			return true, "accepted annotation approved by " + login
		}
		others = append(others, login)
	}
	if len(others) > 0 && len(teams) > 0 {
		unreadable := ""
		members := make([][]string, len(teams))
		for i, t := range teams {
			m, err := b.teamMembers(ctx, t)
			if err != nil && unreadable == "" {
				unreadable = t
			}
			members[i] = m
		}
		for _, login := range others {
			for i, t := range teams {
				if slices.Contains(members[i], login) {
					return true, fmt.Sprintf("accepted annotation approved by %s (team %s)", login, t)
				}
			}
		}
		if unreadable != "" {
			return false, "the accepted annotation cannot be checked: team " + unreadable + " could not be read"
		}
	}
	sha := b.pr.HeadSHA
	if len(sha) > 12 {
		sha = sha[:12]
	}
	return false, "the accepted annotation has no approving review on head " + sha +
		" from gates.bypassApprovers by someone other than the author and the promoter"
}

// load reads the pull request and its reviews once. A login's latest
// APPROVED, CHANGES_REQUESTED or DISMISSED review decides; COMMENTED and
// PENDING do not. An approval counts only on the current head commit, so a
// commit pushed after it (for example, one that adds the annotation) needs a
// new approval.
func (b *bypass) load(ctx context.Context) {
	if b.loaded {
		return
	}
	b.loaded = true
	pr, err := b.reviews.PullRequest(ctx)
	if err == nil {
		var reviews []Review
		if reviews, err = b.reviews.Reviews(ctx); err == nil {
			b.pr = pr
			b.approved = approvedOn(reviews, pr.HeadSHA)
			return
		}
	}
	b.loadErr = err
	b.errors = append(b.errors, "pull-request reviews: "+err.Error())
}

// approvedOn returns the lowercase logins whose latest decisive review is an
// approval of head, in first-review order. head must be a commit SHA, and a
// review with an empty commit_id (null in the API, for example after a
// force-push garbage-collected its commit) approves nothing.
func approvedOn(reviews []Review, head string) []string {
	if !validSHA(head) {
		return nil
	}
	latest := map[string]Review{}
	var order []string
	for _, rv := range reviews {
		switch rv.State {
		case "APPROVED", "CHANGES_REQUESTED", "DISMISSED":
			login := strings.ToLower(rv.Login)
			if _, seen := latest[login]; !seen {
				order = append(order, login)
			}
			latest[login] = rv
		}
	}
	var out []string
	for _, login := range order {
		if rv := latest[login]; rv.State == "APPROVED" && rv.CommitID != "" && rv.CommitID == head {
			out = append(out, login)
		}
	}
	return out
}

// teamMembers lists a team's members once per run, lowercased. A team that
// could not be read is not tried again, so its error is recorded once.
func (b *bypass) teamMembers(ctx context.Context, team string) ([]string, error) {
	if m, ok := b.teams[team]; ok {
		return m, nil
	}
	if err, ok := b.teamErrs[team]; ok {
		return nil, err
	}
	org, slug, _ := strings.Cut(team, "/")
	members, err := b.reviews.TeamMembers(ctx, org, slug)
	if err != nil {
		if b.teamErrs == nil {
			b.teamErrs = map[string]error{}
		}
		b.teamErrs[team] = err
		b.errors = append(b.errors, fmt.Sprintf("team %s: %v", team, err))
		return nil, err
	}
	for i := range members {
		members[i] = strings.ToLower(members[i])
	}
	if b.teams == nil {
		b.teams = map[string][]string{}
	}
	b.teams[team] = members
	return members, nil
}

// splitApprovers splits gates.bypassApprovers into lowercase user logins
// ("alice" or "@alice") and teams ("@org/team" becomes "org/team").
func splitApprovers(entries []string) (users, teams []string) {
	for _, e := range entries {
		e = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), "@"))
		switch {
		case e == "":
		case strings.Contains(e, "/"):
			teams = append(teams, e)
		default:
			users = append(users, e)
		}
	}
	return users, teams
}

// matchesPromoter reports whether a GitHub login may be the promoter `by`, a
// Kubernetes username. No verifiable link exists between the two, so the
// match is conservative: the whole username, the part after its last ':', or
// that part without an '@domain' suffix, compared case-insensitively.
func matchesPromoter(login, by string) bool {
	if by == "" {
		return false
	}
	login, b := strings.ToLower(login), strings.ToLower(by)
	last := b[strings.LastIndex(b, ":")+1:]
	local, _, _ := strings.Cut(last, "@")
	return login == b || login == last || login == local
}
