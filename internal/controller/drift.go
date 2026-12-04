package controller

import (
	"slices"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/render"
)

// DriftWindow is the sliding window for DriftFight (design §3).
const DriftWindow = time.Hour

// maxSeedCorrections caps how many corrections seed restores. The seed value
// comes from status, which has no maximum, and only a count of at least
// DriftFightCorrections matters, so the cap keeps a bad status from making
// the operator allocate without limit.
const maxSeedCorrections = 1000

// content returns the parts of a child the operator owns after creation:
// spec and specs. Child metadata is never touched after creation, except
// for adoption.
func content(obj map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"spec", "specs"} {
		if v, ok := obj[k]; ok {
			out[k] = v
		}
	}
	return out
}

// sameContent reports whether a and b have equal spec and specs. EqualValues
// is a subset check, so it runs in both directions.
func sameContent(a, b *unstructured.Unstructured) bool {
	ca, cb := content(a.Object), content(b.Object)
	return render.EqualValues(ca, cb) && render.EqualValues(cb, ca)
}

// driftPaths returns the sorted paths where want and live differ in spec or
// specs, in either direction.
func driftPaths(want, live *unstructured.Unstructured) []string {
	cw, cl := content(want.Object), content(live.Object)
	paths := append(render.DiffPaths(cw, cl), render.DiffPaths(cl, cw)...)
	slices.Sort(paths)
	return slices.Compact(paths)
}

// missingPaths returns the rendered spec paths absent from or unequal in the
// object the API server would store: fields it pruned or rewrote.
func missingPaths(rendered, stored *unstructured.Unstructured) []string {
	return render.DiffPaths(content(rendered.Object), content(stored.Object))
}

// fieldManagers lists the managedFields manager names other than the
// operator's, sorted and unique. Clients choose these names, so they are
// hints, never identities.
func fieldManagers(live *unstructured.Unstructured) []string {
	var out []string
	for _, mf := range live.GetManagedFields() {
		if mf.Manager != "" && mf.Manager != v1alpha1.FieldManagerOperator {
			out = append(out, cleanMessage(mf.Manager))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// driftTracker counts drift corrections per owner uid in a sliding window.
// It lives in memory: a restart or a new leader seeds it from
// status.drift.corrections1h.
type driftTracker struct {
	mu     sync.Mutex
	window time.Duration
	byUID  map[types.UID][]time.Time
}

func newDriftTracker(window time.Duration) *driftTracker {
	return &driftTracker{window: window, byUID: map[types.UID][]time.Time{}}
}

func (d *driftTracker) prune(uid types.UID, now time.Time) []time.Time {
	kept := d.byUID[uid][:0]
	for _, t := range d.byUID[uid] {
		if now.Sub(t) < d.window {
			kept = append(kept, t)
		}
	}
	d.byUID[uid] = kept
	return kept
}

// count returns the corrections inside the window.
func (d *driftTracker) count(uid types.UID, now time.Time) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.prune(uid, now))
}

// add records one correction at now.
func (d *driftTracker) add(uid types.UID, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.byUID[uid] = append(d.prune(uid, now), now)
}

// seed records n corrections at "at" for an owner the tracker has not seen,
// when at is inside the window, at most maxSeedCorrections of them. It
// restores DriftFight after a restart.
func (d *driftTracker) seed(uid types.UID, n int, at, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, seen := d.byUID[uid]; seen {
		return
	}
	d.byUID[uid] = nil
	if n <= 0 || now.Sub(at) >= d.window {
		return
	}
	n = min(n, maxSeedCorrections)
	for range n {
		d.byUID[uid] = append(d.byUID[uid], at)
	}
}

// expiresIn returns how long until the oldest correction leaves the window.
func (d *driftTracker) expiresIn(uid types.UID, now time.Time) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	kept := d.prune(uid, now)
	if len(kept) == 0 {
		return 0
	}
	return d.window - now.Sub(kept[0])
}

// forget drops an owner, for example after it is deleted.
func (d *driftTracker) forget(uid types.UID) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.byUID, uid)
}
