package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
	"github.com/nomothetes/nomothetes/internal/render"
)

// AnnotationProbeFor on a probe holds the RenderedHash of the primary content
// it validates. A probe whose value differs is stale and is replaced.
const AnnotationProbeFor = "policy.nomothetes.io/probe-for"

type probeResult int

const (
	probePending probeResult = iota
	probeValid
	probeInvalid
	probeTimedOut
	probeValidatorOff
	probeOperatorDown
	// probeApplyFailed: the probe could not be written (ApplyFailed) or
	// render.Probe refused the content (InvalidSpec). failed holds which.
	probeApplyFailed
)

type probeOutcome struct {
	result  probeResult
	message string
	failed  *cond
	requeue time.Duration
}

// probe runs one step of the Cilium probe flow (design §3 step 5) without
// blocking: it creates the probe, or reads its Valid condition, and deletes
// it on every result except pending.
func (r *Reconciler) probe(ctx context.Context, p v1alpha1.PolicyObject, ch *render.Child, facts Facts, now time.Time) (probeOutcome, error) {
	// "Validator off" comes from configuration, never from a missing
	// condition (design §3 step 5, §16.3 item 2). DESIGN DEVIATION 2: an
	// operator without its leader lease means "wait", not "write
	// unvalidated".
	if facts.ValidatorDisabled {
		return probeOutcome{result: probeValidatorOff}, nil
	}
	if !facts.Cilium.OperatorLeaseHeld {
		return probeOutcome{result: probeOperatorDown, requeue: 30 * time.Second,
			message: "cilium-operator holds no leader lease, so the update cannot be validated; the enforced child is unchanged"}, nil
	}
	key := string(p.GetUID()) + "/" + ch.RenderedHash
	timeout := r.cfg.Reconcile.ProbeTimeout.Duration
	if until, ok := r.retryAt(key); ok && now.Before(until) {
		// The last probe for this content timed out. Deleting it fired a
		// watch event; do not create the next one until the back-off ends.
		return probeOutcome{result: probeTimedOut, requeue: until.Sub(now),
			message: fmt.Sprintf("Cilium reported no Valid condition on the probe within %s; the enforced child is unchanged; retrying after %s", timeout, until.UTC().Format(time.RFC3339))}, nil
	}
	rendered, err := render.Probe(ch)
	if err != nil {
		if render.IsInvalidSpec(err) {
			// M0.02 keeps rendered primaries from failing Probe, so this is
			// defensive. A retry cannot fix the spec: report InvalidSpec
			// (Applied=False, lastFailure) and wait for the policy to change.
			return probeOutcome{result: probeApplyFailed, failed: condFalse(v1alpha1.ReasonInvalidSpec, err.Error())}, nil
		}
		return probeOutcome{}, err
	}
	want := rendered.Object.DeepCopy()
	ann := want.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	ann[AnnotationProbeFor] = ch.RenderedHash
	want.SetAnnotations(ann)
	waiting := probeOutcome{result: probePending, requeue: r.poll,
		message: fmt.Sprintf("waiting for Cilium to validate probe %s", want.GetName())}

	live, err := r.getChild(ctx, want)
	if err != nil {
		return probeOutcome{}, err
	}
	if live != nil && live.GetAnnotations()[AnnotationProbeFor] != ch.RenderedHash {
		if err := r.deleteObject(ctx, live); err != nil {
			return probeOutcome{}, err
		}
		live = nil
	}
	if live == nil {
		_, failed, err := r.create(ctx, want)
		switch {
		case err != nil && apierrors.IsAlreadyExists(err):
			return waiting, nil
		case err != nil:
			return probeOutcome{}, err
		case failed != nil:
			return probeOutcome{result: probeApplyFailed, failed: failed}, nil
		}
		return waiting, nil
	}

	valid := validCondition(live)
	var out probeOutcome
	switch {
	case valid != nil && valid.Status == metav1.ConditionTrue:
		out = probeOutcome{result: probeValid}
		probeResults.WithLabelValues("valid").Inc()
	case valid != nil && valid.Status == metav1.ConditionFalse:
		out = probeOutcome{result: probeInvalid, message: valid.Message}
		probeResults.WithLabelValues("invalid").Inc()
	case now.Sub(live.GetCreationTimestamp().Time) >= timeout:
		out = probeOutcome{result: probeTimedOut, requeue: timeout,
			message: fmt.Sprintf("Cilium reported no Valid condition on probe %s within %s; the enforced child is unchanged", live.GetName(), timeout)}
		probeResults.WithLabelValues("timeout").Inc()
		r.setRetryAt(key, now.Add(timeout))
	default:
		return waiting, nil
	}
	if out.result != probeTimedOut {
		r.setRetryAt(key, time.Time{})
	}
	if err := r.deleteObject(ctx, live); err != nil {
		return probeOutcome{}, err
	}
	return out, nil
}

// retryAt returns when a timed-out probe for key may be created again.
func (r *Reconciler) retryAt(key string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.probeRetry[key]
	return t, ok
}

// setRetryAt records the back-off for key; a zero time clears it. Expired
// entries are dropped, so the map stays small.
func (r *Reconciler) setRetryAt(key string, t time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.probeRetry == nil {
		r.probeRetry = map[string]time.Time{}
	}
	now := r.now()
	for k, until := range r.probeRetry {
		if until.Before(now) {
			delete(r.probeRetry, k)
		}
	}
	if t.IsZero() {
		delete(r.probeRetry, key)
		return
	}
	r.probeRetry[key] = t
}

// deleteObject deletes u with a uid precondition and ignores NotFound.
func (r *Reconciler) deleteObject(ctx context.Context, u *unstructured.Unstructured) error {
	uid := u.GetUID()
	err := r.writer.Delete(ctx, u, client.Preconditions{UID: &uid})
	if apierrors.IsNotFound(err) || apierrors.IsConflict(err) {
		return nil
	}
	return err
}

// ProbeSweeper deletes probes older than ProbeMaxAge once, when the operator
// becomes leader (design §3: "At startup, any *-nmt-probe older than 5
// minutes is removed").
type ProbeSweeper struct {
	reader client.Reader
	writer client.Client
	cfg    *opconfig.Config
	now    func() time.Time
}

// NeedLeaderElection implements manager.LeaderElectionRunnable.
func (s *ProbeSweeper) NeedLeaderElection() bool { return true }

// Start implements manager.Runnable. It sweeps once and returns.
func (s *ProbeSweeper) Start(ctx context.Context) error {
	n, err := s.Sweep(ctx)
	logger := log.FromContext(ctx).WithName("probe-sweeper")
	if err != nil {
		logger.Error(err, "sweeping stale probes failed")
		return nil
	}
	logger.Info("swept stale probes", "deleted", n)
	return nil
}

// Sweep deletes managed probes older than ProbeMaxAge in every enabled
// Cilium family and returns how many it deleted.
func (s *ProbeSweeper) Sweep(ctx context.Context) (int, error) {
	deleted := 0
	maxAge := s.cfg.Reconcile.ProbeMaxAge.Duration
	for _, k := range []kinds.Kind{kinds.CiliumNetworkPolicy, kinds.CiliumClusterwideNetworkPolicy} {
		if !s.cfg.Kinds.Enabled(k.Family) {
			continue
		}
		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(k.GVK().GroupVersion().WithKind(k.Kind + "List"))
		err := s.reader.List(ctx, list, client.MatchingLabels{v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue})
		if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return deleted, err
		}
		for i := range list.Items {
			item := &list.Items[i]
			if !strings.HasSuffix(item.Name, render.ProbeSuffix) || s.now().Sub(item.CreationTimestamp.Time) < maxAge {
				continue
			}
			item.SetGroupVersionKind(k.GVK())
			err := s.writer.Delete(ctx, item, client.Preconditions{UID: &item.UID})
			if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				return deleted, err
			}
			if err == nil {
				deleted++
			}
		}
	}
	return deleted, nil
}
