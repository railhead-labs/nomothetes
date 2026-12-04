package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/render"
)

// Event reasons the operator emits on the MP or CMP.
const (
	EventAdopted        = "Adopted"
	EventApplyFailed    = "ApplyFailed"
	EventChildDeleted   = "ChildDeleted"
	EventDriftCorrected = "DriftCorrected"
	EventDriftDetected  = "DriftDetected"
	EventDriftFight     = "DriftFight"
	EventProbeInvalid   = "ProbeInvalid"
)

// strict is passed on every child write: unknown or duplicate fields are a
// 400 error instead of a silent prune.
var strict = client.FieldValidation("Strict")

// childOutcome is what writeChild decided for one rendered child.
type childOutcome struct {
	status v1alpha1.ChildStatus
	// created is the live child's server-set creationTimestamp.
	created *metav1.Time
	// held: the live child keeps its previous content (probe pending,
	// probe rejected, timed out, or Cilium operator unavailable).
	held bool
	// probing: a probe for this child exists and is still awaited.
	probing bool
	// applyErr is set for NameConflict and ApplyFailed.
	applyErr   *cond
	verdictMsg string

	driftPaths  []string
	managers    []string
	driftReport bool
	driftFight  bool
	corrected   bool
	requeue     time.Duration
}

// ownership is the relation between a live object and the policy.
type ownership int

const (
	owned ownership = iota
	adoptable
	conflict
)

// writeChild runs design §3 step 4 for one rendered child, the probe flow of
// step 5 for a Cilium primary whose content changed, and step 6's verdict.
func (r *Reconciler) writeChild(ctx context.Context, p v1alpha1.PolicyObject, ch *render.Child, facts Facts, now time.Time) (*childOutcome, error) {
	want := ch.Object.DeepCopy()
	co := &childOutcome{status: v1alpha1.ChildStatus{
		Role:         ch.Role,
		APIVersion:   want.GetAPIVersion(),
		Kind:         want.GetKind(),
		Namespace:    want.GetNamespace(),
		Name:         want.GetName(),
		RenderedHash: ch.RenderedHash,
	}}
	rec := findChild(p.PolicyStatus().Children, ch.Role, want.GetName())
	if rec != nil {
		co.status.UID = rec.UID
		co.status.ValidatedHash = rec.ValidatedHash
		co.status.AppliedAt = rec.AppliedAt
		co.status.Verdict = rec.Verdict
	}

	live, err := r.getChild(ctx, want)
	if err != nil {
		return nil, err
	}
	wrote := false
	if live == nil {
		created, failed, err := r.create(ctx, want)
		switch {
		case err != nil && apierrors.IsAlreadyExists(err):
			// Created since our read, by us or someone else: decide on the live object.
			if live, err = r.getChild(ctx, want); err != nil {
				return nil, err
			}
			if live == nil {
				return nil, fmt.Errorf("%s %s: AlreadyExists, then NotFound; retrying", want.GetKind(), want.GetName())
			}
		case err != nil:
			return nil, err
		case failed != nil:
			co.applyErr = failed
			r.event(p, corev1.EventTypeWarning, EventApplyFailed, "Create", failed.Message)
			return co, nil
		default:
			childWrites.WithLabelValues(want.GetKind(), string(ch.Role), "create").Inc()
			if ch.Role == v1alpha1.RolePrimary {
				r.markWritten(p, ch.RenderedHash)
			}
			co.status.AppliedAt = &metav1.Time{Time: now}
			r.verdict(co, created, ch, facts, now, true)
			return co, nil
		}
	}

	rel, why := ownershipOf(p, ch.Role, live)
	if rel == conflict {
		co.applyErr = condFalse(v1alpha1.ReasonNameConflict, fmt.Sprintf("%s %s already exists and %s", live.GetKind(), objectName(live), why))
		return co, nil
	}
	body := desiredBody(live, want, rel == adoptable, render.OwnerOf(p))
	dry, failed, err := r.dryRunUpdate(ctx, body)
	if err != nil {
		return nil, err
	}
	if failed != nil {
		co.applyErr = failed
		r.event(p, corev1.EventTypeWarning, EventApplyFailed, "DryRun", failed.Message)
		return co, nil
	}
	changed := !sameContent(dry, live)
	validated := rec != nil && rec.ValidatedHash == ch.RenderedHash
	update := rec == nil || rec.RenderedHash != ch.RenderedHash || p.GetGeneration() != p.PolicyStatus().ObservedGeneration
	// inFlight: an earlier pass already holds this content in the probe flow
	// (pending, timed out or rejected). Without it, a hand edit of a primary
	// that was never validated (validator off) would look like an update:
	// drift: Report would be ignored and DriftFight would never count.
	// verdict also gives Pending or Invalid to content this process wrote:
	// Pending while Cilium has not written Valid yet (no cilium-operator
	// leader, or no Valid within ProbeTimeout), Invalid once Cilium writes
	// Valid=False on the live child. That content is not held, so a live
	// difference is drift. The probe flow drops the record when it starts;
	// a pass that finds the rendered content in place records it again.
	// After a restart the record is gone until such a pass, so a primary
	// hand-edited before the restart counts as in flight again.
	inFlight := rec != nil && rec.RenderedHash == ch.RenderedHash &&
		(rec.Verdict == v1alpha1.VerdictPending || rec.Verdict == v1alpha1.VerdictInvalid) &&
		!r.isWritten(p, ch.RenderedHash)

	write := false
	switch {
	case !changed:
		write = rel == adoptable // metadata only
		// The live primary already holds the rendered content, so nothing is
		// held in the probe flow (a reverted update, say): a later live
		// difference is drift. This also restores the record after a restart.
		if ch.Role == v1alpha1.RolePrimary {
			r.markWritten(p, ch.RenderedHash)
		}
	case ch.Role == v1alpha1.RolePrimary && !validated && (update || inFlight):
		// A content change of an enforced Cilium child: validate it first.
		if rec != nil && rec.RenderedHash == ch.RenderedHash && rec.Verdict == v1alpha1.VerdictInvalid {
			co.held = true
			co.verdictMsg = "Cilium rejected this content; the enforced child is unchanged. Change the policy to retry."
			return co, nil
		}
		// From here the content is held in the probe flow, not written, so
		// an earlier write of the same content must not make it drift.
		r.forgetWritten(client.ObjectKeyFromObject(p))
		pr, err := r.probe(ctx, p, ch, facts, now)
		if err != nil {
			return nil, err
		}
		switch pr.result {
		case probeValid:
			co.status.ValidatedHash = ch.RenderedHash
			write = true
		case probeValidatorOff:
			write = true
		case probeApplyFailed:
			// The probe was not written, or render.Probe refused the
			// content (InvalidSpec). Nothing validated this content, so
			// keep it in the probe flow: the next pass probes it again
			// instead of taking the difference for drift and writing it.
			co.status.Verdict = v1alpha1.VerdictPending
			co.applyErr = pr.failed
			return co, nil
		case probeInvalid:
			co.held = true
			co.status.Verdict = v1alpha1.VerdictInvalid
			co.verdictMsg = pr.message
			r.event(p, corev1.EventTypeWarning, EventProbeInvalid, "Validate", "Cilium rejected the update; the enforced child is unchanged: "+pr.message)
			return co, nil
		default: // pending, timed out, operator unavailable
			co.held = true
			co.probing = pr.result == probePending
			co.status.Verdict = v1alpha1.VerdictPending
			co.verdictMsg = pr.message
			co.requeue = pr.requeue
			return co, nil
		}
	case update:
		write = true
	default:
		co.driftPaths = driftPaths(dry, live)
		co.managers = fieldManagers(live)
		switch {
		case p.PolicySpec().Drift == v1alpha1.DriftReport:
			co.driftReport = true
			r.event(p, corev1.EventTypeWarning, EventDriftDetected, "Report",
				fmt.Sprintf("%s %s differs at %s", live.GetKind(), live.GetName(), strings.Join(co.driftPaths, ", ")))
		case r.drift.count(p.GetUID(), now) >= int(r.cfg.Reconcile.DriftFightCorrections):
			co.driftFight = true
			r.event(p, corev1.EventTypeWarning, EventDriftFight, "Correct",
				fmt.Sprintf("%s %s keeps drifting; correction stopped", live.GetKind(), live.GetName()))
		default:
			write = true
			co.corrected = true
		}
	}

	if write {
		updated, failed, err := r.update(ctx, body)
		if err != nil {
			return nil, err
		}
		if failed != nil {
			co.applyErr = failed
			r.event(p, corev1.EventTypeWarning, EventApplyFailed, "Update", failed.Message)
			return co, nil
		}
		live, wrote = updated, true
		if ch.Role == v1alpha1.RolePrimary {
			r.markWritten(p, ch.RenderedHash)
		}
		co.status.AppliedAt = &metav1.Time{Time: now}
		op := "update"
		if rel == adoptable {
			op = "adopt"
			r.event(p, corev1.EventTypeNormal, EventAdopted, "Adopt", fmt.Sprintf("adopted %s %s", live.GetKind(), objectName(live)))
		}
		childWrites.WithLabelValues(live.GetKind(), string(ch.Role), op).Inc()
		if co.corrected {
			r.drift.add(p.GetUID(), now)
			driftCorrections.WithLabelValues(live.GetKind()).Inc()
			r.event(p, corev1.EventTypeNormal, EventDriftCorrected, "Correct",
				fmt.Sprintf("rewrote %s %s at %s", live.GetKind(), live.GetName(), strings.Join(co.driftPaths, ", ")))
		}
	}
	r.verdict(co, live, ch, facts, now, wrote || !changed)
	return co, nil
}

// markWritten records that p's primary child holds the content with rendered
// hash h because this process wrote it or found it already in place.
func (r *Reconciler) markWritten(p v1alpha1.PolicyObject, h string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.written == nil {
		r.written = map[types.NamespacedName]string{}
	}
	r.written[client.ObjectKeyFromObject(p)] = string(p.GetUID()) + "/" + h
}

// isWritten reports whether the content this process last wrote to p's
// primary child, or last found in place there, has rendered hash h.
func (r *Reconciler) isWritten(p v1alpha1.PolicyObject, h string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.written[client.ObjectKeyFromObject(p)] == string(p.GetUID())+"/"+h
}

// forgetWritten drops the record of a policy that no longer exists, or whose
// primary content has entered the probe flow.
func (r *Reconciler) forgetWritten(key types.NamespacedName) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.written, key)
}

// verdict sets the Cilium verdict (design §3 step 6). matches is true when
// the live child holds the rendered content.
func (r *Reconciler) verdict(co *childOutcome, live *unstructured.Unstructured, ch *render.Child, facts Facts, now time.Time, matches bool) {
	co.status.UID = string(live.GetUID())
	ts := live.GetCreationTimestamp()
	co.created = &ts
	valid := validCondition(live)
	switch {
	case co.status.ValidatedHash == ch.RenderedHash:
		// Validated by the probe or an earlier own Valid. A live Valid=False
		// newer than our last write overrides it.
		if valid != nil && valid.Status == metav1.ConditionFalse && co.status.AppliedAt != nil && !valid.LastTransitionTime.Before(co.status.AppliedAt) {
			co.status.Verdict, co.verdictMsg = v1alpha1.VerdictInvalid, valid.Message
		} else {
			co.status.Verdict, co.verdictMsg = v1alpha1.VerdictValid, ""
		}
	case matches && valid != nil && valid.Status == metav1.ConditionTrue:
		co.status.Verdict, co.verdictMsg = v1alpha1.VerdictValid, ""
		co.status.ValidatedHash = ch.RenderedHash
	case matches && valid != nil && valid.Status == metav1.ConditionFalse:
		co.status.Verdict, co.verdictMsg = v1alpha1.VerdictInvalid, valid.Message
	case facts.ValidatorDisabled:
		co.status.Verdict, co.verdictMsg = v1alpha1.VerdictNotValidated, "the Cilium policy validator is off (validate-network-policy=false)"
	case !facts.Cilium.OperatorLeaseHeld:
		co.status.Verdict, co.verdictMsg = v1alpha1.VerdictPending, "cilium-operator holds no leader lease, so nothing writes Valid"
		co.requeue = 30 * time.Second
	default:
		since := ts.Time
		if co.status.AppliedAt != nil && co.status.AppliedAt.After(since) {
			since = co.status.AppliedAt.Time
		}
		timeout := r.cfg.Reconcile.ProbeTimeout.Duration
		if now.Sub(since) < timeout {
			co.status.Verdict, co.verdictMsg = v1alpha1.VerdictPending, fmt.Sprintf("waiting for Cilium to report Valid on %s", live.GetName())
			co.requeue = r.poll
		} else {
			co.status.Verdict, co.verdictMsg = v1alpha1.VerdictPending, fmt.Sprintf("Cilium reported no Valid condition on %s within %s", live.GetName(), timeout)
			co.requeue = time.Minute
		}
	}
}

// ownershipOf decides whether p owns live, may adopt it, or conflicts with
// it. Only the primary child can be adopted: the authorizer VAP checks the
// requester's rights on the primary's identity only (M0.04).
func ownershipOf(p v1alpha1.PolicyObject, role v1alpha1.ChildRole, live *unstructured.Unstructured) (ownership, string) {
	if ref := metav1.GetControllerOf(live); ref != nil {
		if ref.UID == p.GetUID() {
			return owned, ""
		}
		return conflict, "is controlled by another owner"
	}
	if role != v1alpha1.RolePrimary {
		return conflict, "is not owned by this policy, and only the primary child can be adopted"
	}
	raw, ok := p.GetAnnotations()[v1alpha1.AnnotationAdopt]
	if !ok {
		return conflict, "is not owned by this policy; adoption needs the " + v1alpha1.AnnotationAdopt + " annotation naming it and the " + v1alpha1.LabelAdoptable + " label"
	}
	ref, err := v1alpha1.ParseAdoptRef(raw)
	if err != nil {
		return conflict, "is not owned by this policy, and the adopt annotation is malformed"
	}
	if ref.APIVersion != live.GetAPIVersion() || ref.Kind != live.GetKind() || ref.Namespace != live.GetNamespace() ||
		ref.Name != live.GetName() || ref.UID != string(live.GetUID()) {
		return conflict, "is not the object the adopt annotation names (kind, namespace, name and uid must match)"
	}
	if live.GetLabels()[v1alpha1.LabelAdoptable] != v1alpha1.OwnerValueOf(p) {
		return conflict, "has no " + v1alpha1.LabelAdoptable + "=" + v1alpha1.OwnerValueOf(p) + " label; a human must set it with their own credentials"
	}
	return adoptable, ""
}

// desiredBody is the PUT body: the live object's metadata (with its
// resourceVersion as the precondition) and the rendered spec and specs. On
// adoption it also copies the operator labels from the rendered child
// (managed-by, owner and, when present, protected), sets the controller
// ownerReference and removes the adoptable label.
func desiredBody(live, want *unstructured.Unstructured, adopt bool, owner render.Owner) *unstructured.Unstructured {
	body := live.DeepCopy()
	delete(body.Object, "status")
	for _, k := range []string{"spec", "specs"} {
		if v, ok := want.Object[k]; ok {
			body.Object[k] = runtime.DeepCopyJSONValue(v)
		} else {
			delete(body.Object, k)
		}
	}
	if !adopt {
		return body
	}
	labels := body.GetLabels()
	if labels == nil {
		labels = map[string]string{}
	}
	labels[v1alpha1.LabelManagedBy] = v1alpha1.LabelManagedByValue
	labels[v1alpha1.LabelOwner] = owner.LabelValue()
	delete(labels, v1alpha1.LabelAdoptable)
	if v, ok := want.GetLabels()[v1alpha1.LabelProtected]; ok {
		labels[v1alpha1.LabelProtected] = v
	}
	body.SetLabels(labels)
	refs := []metav1.OwnerReference{}
	for _, ref := range body.GetOwnerReferences() {
		if ref.Controller == nil || !*ref.Controller {
			refs = append(refs, ref)
		}
	}
	if ref := owner.OwnerReference(); ref != nil {
		refs = append(refs, *ref)
	}
	body.SetOwnerReferences(refs)
	return body
}

// getChild reads a child uncached. It returns nil, nil when it does not exist.
func (r *Reconciler) getChild(ctx context.Context, want *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	live := &unstructured.Unstructured{}
	live.SetGroupVersionKind(want.GroupVersionKind())
	err := r.reader.Get(ctx, client.ObjectKeyFromObject(want), live)
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return live, nil
}

// create does a Strict dry-run create, checks warnings and pruned fields,
// then creates. failed is set for ApplyFailed; err for transient errors and
// AlreadyExists.
func (r *Reconciler) create(ctx context.Context, want *unstructured.Unstructured) (*unstructured.Unstructured, *cond, error) {
	dry := want.DeepCopy()
	wctx, sink := withWarningSink(ctx)
	if err := r.writer.Create(wctx, dry, client.DryRunAll, strict); err != nil {
		failed, err := applyFailed(err)
		return nil, failed, err
	}
	if failed := checkResult(want, dry, sink); failed != nil {
		return nil, failed, nil
	}
	obj := want.DeepCopy()
	if err := r.writer.Create(ctx, obj, strict); err != nil {
		failed, err := applyFailed(err)
		return nil, failed, err
	}
	return obj, nil, nil
}

// dryRunUpdate sends PUT ?dryRun=All&fieldValidation=Strict and returns the
// object the API server would store.
func (r *Reconciler) dryRunUpdate(ctx context.Context, body *unstructured.Unstructured) (*unstructured.Unstructured, *cond, error) {
	dry := body.DeepCopy()
	wctx, sink := withWarningSink(ctx)
	if err := r.writer.Update(wctx, dry, client.DryRunAll, strict); err != nil {
		failed, err := applyFailed(err)
		return nil, failed, err
	}
	if failed := checkResult(body, dry, sink); failed != nil {
		return nil, failed, nil
	}
	return dry, nil, nil
}

// update sends the real Strict PUT. The body's resourceVersion is the precondition.
func (r *Reconciler) update(ctx context.Context, body *unstructured.Unstructured) (*unstructured.Unstructured, *cond, error) {
	obj := body.DeepCopy()
	if err := r.writer.Update(ctx, obj, strict); err != nil {
		failed, err := applyFailed(err)
		return nil, failed, err
	}
	return obj, nil, nil
}

// checkResult maps a warning or a pruned rendered field to ApplyFailed.
func checkResult(want, stored *unstructured.Unstructured, sink *warningSink) *cond {
	if w := sink.Messages(); len(w) > 0 {
		return condFalse(v1alpha1.ReasonApplyFailed, "API server warning: "+strings.Join(w, "; "))
	}
	if m := missingPaths(want, stored); len(m) > 0 {
		return condFalse(v1alpha1.ReasonApplyFailed, "fields missing from the stored object: "+strings.Join(m, ", "))
	}
	return nil
}

// applyFailed maps errors the request itself caused (400, 403, 413, 422) to
// ApplyFailed and returns every other error for a retry.
func applyFailed(err error) (*cond, error) {
	switch {
	case apierrors.IsAlreadyExists(err):
		return nil, err
	case apierrors.IsBadRequest(err), apierrors.IsInvalid(err), apierrors.IsForbidden(err), apierrors.IsRequestEntityTooLargeError(err):
		return condFalse(v1alpha1.ReasonApplyFailed, err.Error()), nil
	}
	return nil, err
}

// cleanup deletes the probe when none is awaited, and children this policy
// controls that are no longer rendered once every desired child is settled
// (make before break).
func (r *Reconciler) cleanup(ctx context.Context, p v1alpha1.PolicyObject, res *render.Result, desired map[string]bool, deleteProbe, deleteStale bool) error {
	if !deleteProbe && !deleteStale {
		return nil
	}
	probeName := render.ProbeName(p.GetName())
	for _, gvk := range childKinds(p, res) {
		list := &metav1.PartialObjectMetadataList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		opts := []client.ListOption{client.MatchingLabels{v1alpha1.LabelOwner: v1alpha1.OwnerValueOf(p)}}
		if !p.ClusterScoped() {
			opts = append(opts, client.InNamespace(p.GetNamespace()))
		}
		if err := r.reader.List(ctx, list, opts...); err != nil {
			if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
				continue
			}
			return err
		}
		for i := range list.Items {
			item := &list.Items[i]
			ref := metav1.GetControllerOf(item)
			if ref == nil || ref.UID != p.GetUID() || desired[item.Name] {
				continue
			}
			isProbe := item.Name == probeName
			if (isProbe && !deleteProbe) || (!isProbe && !deleteStale) {
				continue
			}
			item.SetGroupVersionKind(gvk)
			if err := r.writer.Delete(ctx, item, client.Preconditions{UID: &item.UID}); err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
				return err
			}
			if !isProbe {
				childWrites.WithLabelValues(gvk.Kind, "", "delete").Inc()
				r.event(p, corev1.EventTypeNormal, EventChildDeleted, "Delete", fmt.Sprintf("deleted %s %s", gvk.Kind, item.Name))
			}
		}
	}
	return nil
}

// deleteCandidates deletes every child p controls except its primary, which
// keeps the policy's name (M0.02), and the probe. The pass calls it when
// cilium-config is unreadable (Forbidden, or failing for more than
// ciliumConfigGrace; T3): candidates are then unsafe (design §16.3 item 8),
// while everything else waits for facts the pass can trust. The InvalidSpec
// and ProtectedNamespace exits call it too while ShadowSafe is false,
// because they return before cleanup.
func (r *Reconciler) deleteCandidates(ctx context.Context, p v1alpha1.PolicyObject) error {
	return r.cleanup(ctx, p, &render.Result{}, map[string]bool{p.GetName(): true}, false, true)
}

// childKinds lists the kinds this policy has or had children of: the rendered
// children's kinds plus those recorded in status.children.
func childKinds(p v1alpha1.PolicyObject, res *render.Result) []schema.GroupVersionKind {
	seen := map[schema.GroupVersionKind]bool{}
	var out []schema.GroupVersionKind
	add := func(apiVersion, kind string) {
		k, ok := kinds.Lookup(apiVersion, kind)
		if !ok || seen[k.GVK()] {
			return
		}
		seen[k.GVK()] = true
		out = append(out, k.GVK())
	}
	for _, ch := range res.Children() {
		add(ch.Object.GetAPIVersion(), ch.Object.GetKind())
	}
	for _, c := range p.PolicyStatus().Children {
		add(c.APIVersion, c.Kind)
	}
	if len(out) == 0 {
		// Nothing rendered and nothing recorded: the owner's default kind.
		if p.ClusterScoped() {
			out = append(out, kinds.CiliumClusterwideNetworkPolicy.GVK())
		} else {
			out = append(out, kinds.CiliumNetworkPolicy.GVK())
		}
	}
	return out
}

// validCondition returns the Cilium Valid condition of an object, or nil.
func validCondition(u *unstructured.Unstructured) *metav1.Condition {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if !ok || m["type"] != "Valid" {
			continue
		}
		out := &metav1.Condition{Type: "Valid"}
		if s, ok := m["status"].(string); ok {
			out.Status = metav1.ConditionStatus(s)
		}
		if s, ok := m["message"].(string); ok {
			out.Message = s
		}
		if s, ok := m["lastTransitionTime"].(string); ok {
			if t, err := time.Parse(time.RFC3339, s); err == nil {
				out.LastTransitionTime = metav1.NewTime(t)
			}
		}
		return out
	}
	return nil
}

func findChild(cs []v1alpha1.ChildStatus, role v1alpha1.ChildRole, name string) *v1alpha1.ChildStatus {
	for i := range cs {
		if cs[i].Role == role && cs[i].Name == name {
			return &cs[i]
		}
	}
	return nil
}

func objectName(u client.Object) string {
	if u.GetNamespace() == "" {
		return u.GetName()
	}
	return u.GetNamespace() + "/" + u.GetName()
}

// event emits an Event on the policy with a sanitized note.
func (r *Reconciler) event(p v1alpha1.PolicyObject, eventType, reason, action, note string) {
	if r.recorder == nil {
		return
	}
	r.recorder.Eventf(p, nil, eventType, reason, action, "%s", cleanMessage(note))
}
