// Package controller is the Nomothetes operator's reconcile loop (design §3).
// One Reconciler type serves ManagedPolicy and ClusterManagedPolicy. It renders
// children with internal/render, writes only children it owns, validates Cilium
// updates with a throw-away probe before touching the enforced child, corrects
// or reports drift, and writes the controllers' verdicts into status. Cleanup
// is by ownerReferences and garbage collection; there are no finalizers.
package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/nomoinfo"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// ProtectedFunc decides ProtectedNamespace. admission.CheckProtected is the
// default; tests may pass their own.
type ProtectedFunc func(p v1alpha1.PolicyObject, rendered *render.Result, cfg *opconfig.Config) admission.ProtectedDecision

// Reconciler reconciles one kind: ManagedPolicy or ClusterManagedPolicy.
type Reconciler struct {
	kind      string
	cache     client.Client // cached reads of MP and CMP; status writes (field owner set)
	reader    client.Reader // uncached reads of children and probes
	writer    client.Client // uncached child writes: field owner set, warnings collected per request
	cfg       *opconfig.Config
	guard     admission.Guard
	protected ProtectedFunc
	facts     FactsSource
	kinds     *KindChecker
	recorder  events.EventRecorder
	drift     *driftTracker
	now       func() time.Time
	poll      time.Duration

	mu         sync.Mutex
	probeRetry map[string]time.Time // owner uid + "/" + rendered hash -> earliest next probe
	// written: policy key -> owner uid + "/" + rendered hash of the primary
	// content this process last wrote itself (create or PUT) or last found
	// already in place on the live primary. Lost on restart.
	written map[types.NamespacedName]string
}

// Reconcile implements reconcile.Reconciler.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	// The policy is read uncached: decisions such as "content changed" and
	// the DriftFight count depend on the status this loop wrote last time.
	p := v1alpha1.NewPolicyObject(r.kind)
	if err := r.reader.Get(ctx, req.NamespacedName, p); err != nil {
		if apierrors.IsNotFound(err) {
			// The operator adds no finalizer, so this is usually how a
			// deleted policy arrives: release what is kept for it.
			r.forgetWritten(req.NamespacedName)
			r.drift.release(req.NamespacedName)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// A new uid behind the name means the policy was deleted and re-created
	// between two passes: the old one's tracker entry goes.
	r.drift.bind(req.NamespacedName, p.GetUID())
	if p.GetDeletionTimestamp() != nil {
		// Garbage collection deletes or orphans the children. The operator
		// adds no finalizer and never removes one.
		r.drift.forget(p.GetUID())
		return ctrl.Result{}, nil
	}
	now := r.now()
	if d := p.PolicyStatus().Drift; d != nil && d.DetectedAt != nil {
		r.drift.seed(p.GetUID(), int(d.Corrections1h), d.DetectedAt.Time, now)
	}
	before := p.PolicyStatus().DeepCopy()
	o, requeue, err := r.reconcile(ctx, p, now)
	if err != nil {
		return ctrl.Result{}, err
	}
	setStatus(p, o, now)
	if !equality.Semantic.DeepEqual(before, p.PolicyStatus()) {
		if err := r.cache.Status().Update(ctx, p); err != nil {
			if apierrors.IsConflict(err) {
				// The policy changed since it was read; look again.
				return ctrl.Result{RequeueAfter: r.poll}, nil
			}
			return ctrl.Result{}, err
		}
	}
	resync := r.cfg.Reconcile.Resync.Duration
	if requeue <= 0 || requeue > resync {
		requeue = resync
	}
	return ctrl.Result{RequeueAfter: requeue}, nil
}

// reconcile runs design §3 steps 1 to 6 and returns the outcome and how soon
// to look again (0 means the resync interval).
func (r *Reconciler) reconcile(ctx context.Context, p v1alpha1.PolicyObject, now time.Time) (*outcome, time.Duration, error) {
	o := &outcome{}

	// Step 1: guard. Nothing is written while a VAP or binding differs.
	gr, err := r.guard.Check(ctx)
	if err != nil {
		gr = admission.GuardResult{State: nomoinfo.GuardMissing}
		o.guardMessage = "guard check failed: " + err.Error()
	}
	o.guard = gr.State
	if gr.Blocked() {
		guardBlocked.Set(1)
		if o.guardMessage == "" {
			o.guardMessage = mismatchText(gr.Mismatches)
		}
		return o, time.Minute, nil
	}
	guardBlocked.Set(0)

	if p.PolicySpec().Suspend {
		o.suspended = true
		return o, 0, nil
	}

	// A missing Cilium object already gives the conservative defaults. Any
	// other read error means the facts are a guess, and acting on a guess can
	// change the rendered content (an unknown Cilium minor) or how the primary
	// is written (validator, lease). Retry with back-off instead. One thing is
	// not a guess: an unreadable cilium-config (Forbidden, or failing for more
	// than ciliumConfigGrace; T3) makes candidates unsafe (design §16.3 item
	// 8), so they are deleted before the retry. A shorter failure keeps them.
	facts, err := r.facts.Facts(ctx)
	if err != nil {
		if errors.Is(err, errCiliumConfigUnreadable) {
			if derr := r.deleteCandidates(ctx, p); derr != nil {
				err = errors.Join(err, derr)
			}
		}
		return nil, 0, fmt.Errorf("reading Cilium facts: %w", err)
	}

	res, err := render.Render(render.OwnerOf(p), p.PolicySpec(), render.Options{CiliumMinor: facts.CiliumMinor()})
	if err != nil {
		if render.IsInvalidSpec(err) {
			o.applied = o.fail(condFalse(v1alpha1.ReasonInvalidSpec, err.Error()))
			// This exit ends every pass until the spec changes, so it does
			// not reach cleanup. An unsafe candidate would enforce (design
			// §16.3 item 8): delete it here.
			if !facts.Cilium.Config.ShadowSafe() {
				if err := r.deleteCandidates(ctx, p); err != nil {
					return nil, 0, err
				}
			}
			return o, 0, nil
		}
		return nil, 0, err
	}

	// A candidate only stays non-enforcing while Cilium honours
	// enableDefaultDeny: false (ShadowUnsafe, design §16.3 item 8): the
	// setting must be explicitly true. Here it was read: false, no key, a
	// value that is not a boolean or no cilium-config is unsafe.
	shadowUnsafe := res.Candidate != nil && !facts.Cilium.Config.ShadowSafe()
	// Step 2 judges the children that will be written. When the unsafe
	// candidate is a policy's only child, none is left, and CheckProtected
	// counts a CMP without children as protected, which would report
	// ProtectedNamespace instead of ShadowUnsafe. That policy is judged on
	// its rendered candidate instead; it still writes nothing.
	judged := res
	if shadowUnsafe {
		if res.Primary == nil {
			judged = &render.Result{Owner: res.Owner, Candidate: res.Candidate}
		}
		res.Candidate = nil
	}

	// Step 2: validate. An allowed protected target gets the protected label
	// on every child. The label is content, so MarkProtected also recomputes
	// the hashes and the candidate name (M0.02 contract).
	dec := r.protected(p, judged, r.cfg)
	if dec.Protected && !dec.Allowed {
		o.applied = o.fail(condFalse(v1alpha1.ReasonProtectedNamespace, dec.Message))
		// As for InvalidSpec: no cleanup follows, so an unsafe candidate
		// goes here (design §16.3 item 8).
		if !facts.Cilium.Config.ShadowSafe() {
			if err := r.deleteCandidates(ctx, p); err != nil {
				return nil, 0, err
			}
		}
		return o, 0, nil
	}
	if dec.Protected {
		if err := render.MarkProtected(res); err != nil {
			return nil, 0, err
		}
	}

	// Step 3: target kind.
	for _, ch := range res.Children() {
		k, ok := kinds.Lookup(ch.Object.GetAPIVersion(), ch.Object.GetKind())
		if !ok {
			o.applied = o.fail(condFalse(v1alpha1.ReasonKindNotServed, fmt.Sprintf("%s %s is not an in-scope kind", ch.Object.GetAPIVersion(), ch.Object.GetKind())))
			return o, 0, nil
		}
		reason, msg, err := r.kinds.Check(ctx, k, ch.Object.GetNamespace())
		if err != nil {
			return nil, 0, err
		}
		if reason != "" {
			o.applied = o.fail(condFalse(reason, msg))
			return o, 0, nil
		}
	}

	// Steps 4 to 6: write owned children, run the probe, read verdicts.
	var outs []*childOutcome
	for _, ch := range res.Children() {
		co, err := r.writeChild(ctx, p, ch, facts, now)
		if err != nil {
			return nil, 0, err
		}
		outs = append(outs, co)
	}
	r.summarise(p, o, outs, shadowUnsafe, now)

	probing := slices.ContainsFunc(outs, func(c *childOutcome) bool { return c.probing })
	settled := !slices.ContainsFunc(outs, func(c *childOutcome) bool { return c.applyErr != nil || c.held })
	desired := map[string]bool{}
	for _, ch := range res.Children() {
		desired[ch.Object.GetName()] = true
	}
	// Make before break keeps a stale child until every desired child has
	// settled, but not while candidates are unsafe (design §16.3 item 8): an
	// existing candidate would enforce, so it goes now, even while the primary
	// is held. The primary keeps the policy's name and stays desired, so only
	// candidates are stale then.
	deleteStale := settled || !facts.Cilium.Config.ShadowSafe()
	if err := r.cleanup(ctx, p, res, desired, !probing, deleteStale); err != nil {
		return nil, 0, err
	}

	requeue := time.Duration(0)
	for _, c := range outs {
		if c.requeue > 0 && (requeue == 0 || c.requeue < requeue) {
			requeue = c.requeue
		}
	}
	if o.drifted != nil && o.drifted.Reason == v1alpha1.ReasonDriftFight {
		if d := r.drift.expiresIn(p.GetUID(), now); d > 0 && (requeue == 0 || d < requeue) {
			requeue = d
		}
	}
	return o, requeue, nil
}

// summarise turns the per-child outcomes into conditions, children[],
// candidateSince and the drift status.
func (r *Reconciler) summarise(p v1alpha1.PolicyObject, o *outcome, outs []*childOutcome, shadowUnsafe bool, now time.Time) {
	o.setChildren = true
	held := 0
	var applyErr *cond
	for _, c := range outs {
		o.children = append(o.children, c.status)
		if c.status.Role == v1alpha1.RoleCandidate && c.created != nil {
			o.candidateSince = c.created
		}
		if c.applyErr != nil && applyErr == nil {
			applyErr = c.applyErr
		}
		if c.held {
			held++
		}
	}

	switch {
	case applyErr != nil:
		o.applied = o.fail(applyErr)
	case shadowUnsafe:
		o.applied = o.fail(condFalse(v1alpha1.ReasonShadowUnsafe,
			"cilium-config enable-non-default-deny-policies is not true (false, missing, not a boolean, or no cilium-config), so a candidate would enforce; no candidate child is written and an existing one is deleted"))
	case held > 0:
		o.applied = condTrue(v1alpha1.ReasonApplied, "the enforced child keeps its previous content until Cilium validates the update")
	default:
		o.applied = condTrue(v1alpha1.ReasonApplied, "every child matches the rendered object")
	}

	if applyErr == nil && len(outs) > 0 {
		o.accepted = acceptedFrom(outs)
		if o.accepted.Status == metav1.ConditionFalse && o.failure == nil {
			o.failure = o.accepted
		}
	}

	var paths, managers []string
	var fight, report *childOutcome
	corrected := false
	for _, c := range outs {
		paths = append(paths, c.driftPaths...)
		managers = append(managers, c.managers...)
		if c.driftFight && fight == nil {
			fight = c
		}
		if c.driftReport && report == nil {
			report = c
		}
		corrected = corrected || c.corrected
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	slices.Sort(managers)
	managers = slices.Compact(managers)
	count := int32(r.drift.count(p.GetUID(), now))
	switch {
	case fight != nil:
		o.drifted = condTrue(v1alpha1.ReasonDriftFight, fmt.Sprintf(
			"%s %s keeps drifting: %d corrections in the last hour; correction stopped", fight.status.Kind, fight.status.Name, count))
		if o.failure == nil {
			o.failure = o.drifted
		}
	case report != nil:
		o.drifted = condTrue(v1alpha1.ReasonDriftDetected, fmt.Sprintf(
			"%s %s differs from the rendered object at %s", report.status.Kind, report.status.Name, strings.Join(report.driftPaths, ", ")))
	default:
		o.drifted = condFalse(v1alpha1.ReasonNoDrift, "every child matches the rendered object")
	}
	switch {
	case fight != nil || report != nil || corrected:
		o.drift = &v1alpha1.DriftStatus{DetectedAt: &metav1.Time{Time: now}, Paths: paths, FieldManagers: managers, Corrections1h: count}
	case p.PolicyStatus().Drift != nil && p.PolicyStatus().Drift.Corrections1h != count:
		d := p.PolicyStatus().Drift.DeepCopy()
		d.Corrections1h = count
		o.drift = d
	}
}

// acceptedFrom aggregates child verdicts: any Invalid, then any Pending, then
// any NotValidated, else Accepted.
func acceptedFrom(outs []*childOutcome) *cond {
	pick := func(v v1alpha1.ChildVerdict) *childOutcome {
		for _, c := range outs {
			if c.status.Verdict == v {
				return c
			}
		}
		return nil
	}
	if c := pick(v1alpha1.VerdictInvalid); c != nil {
		return condFalse(v1alpha1.ReasonChildInvalid, fmt.Sprintf("Cilium rejected %s %s: %s", c.status.Kind, c.status.Name, c.verdictMsg))
	}
	if c := pick(v1alpha1.VerdictPending); c != nil {
		return condUnknown(v1alpha1.ReasonPending, c.verdictMsg)
	}
	if c := pick(v1alpha1.VerdictNotValidated); c != nil {
		return condUnknown(v1alpha1.ReasonNotValidated, c.verdictMsg)
	}
	return condTrue(v1alpha1.ReasonAccepted, "Cilium reported Valid=True for every child")
}

// mismatchText joins guard mismatches for the GuardMissing message.
func mismatchText(ms []admission.Mismatch) string {
	if len(ms) == 0 {
		return "a Nomothetes VAP or binding does not match"
	}
	parts := make([]string, len(ms))
	for i, m := range ms {
		parts[i] = m.String()
	}
	return strings.Join(parts, "; ")
}
