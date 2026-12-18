//go:build envtest

package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestCreatePrimaryChild(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

	child := mustGetCilium(t, ns, "api")
	labels := child.GetLabels()
	if labels[v1alpha1.LabelManagedBy] != v1alpha1.LabelManagedByValue || labels[v1alpha1.LabelOwner] != ns+".api" {
		t.Fatalf("child labels = %v", labels)
	}
	if _, ok := labels[v1alpha1.LabelProtected]; ok {
		t.Fatal("an unprotected child must not carry the protected label")
	}
	ref := metav1.GetControllerOf(child)
	if ref == nil || ref.UID != mp.UID || ref.Kind != v1alpha1.KindManagedPolicy || ref.BlockOwnerDeletion == nil || !*ref.BlockOwnerDeletion {
		t.Fatalf("controller ownerReference = %+v (envtest has no GC, so the reference is what we check)", ref)
	}
	if child.GetNamespace() != ns {
		t.Fatalf("child namespace = %q", child.GetNamespace())
	}
	for _, mf := range child.GetManagedFields() {
		if mf.Operation == metav1.ManagedFieldsOperationUpdate && mf.Manager != v1alpha1.FieldManagerOperator && mf.Subresource == "" {
			t.Fatalf("child written by field manager %q", mf.Manager)
		}
	}

	res := rendered(t, mp)
	if len(mp.Status.Children) != 1 {
		t.Fatalf("children = %+v", mp.Status.Children)
	}
	c := mp.Status.Children[0]
	if c.Role != v1alpha1.RolePrimary || c.Name != "api" || c.Namespace != ns || c.UID != string(child.GetUID()) ||
		c.RenderedHash != res.Primary.RenderedHash || c.ValidatedHash != c.RenderedHash || c.Verdict != v1alpha1.VerdictValid || c.AppliedAt == nil {
		t.Fatalf("child status = %+v", c)
	}
	if mp.Status.ObservedGeneration != mp.Generation {
		t.Fatalf("observedGeneration = %d, generation %d", mp.Status.ObservedGeneration, mp.Generation)
	}
	for _, ct := range []string{v1alpha1.ConditionApplied, v1alpha1.ConditionAccepted, v1alpha1.ConditionDrifted} {
		if cd := condition(mp, ct); cd == nil || cd.ObservedGeneration != mp.Generation {
			t.Fatalf("%s = %+v", ct, cd)
		}
	}
	if mp.Status.CandidateSince != nil || mp.Status.Evidence != nil {
		t.Fatal("no candidate: candidateSince and evidence stay empty")
	}
}

func TestStatusWrittenByOperatorFieldManager(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	found := false
	for _, mf := range mp.GetManagedFields() {
		if mf.Subresource == "status" {
			if mf.Manager != v1alpha1.FieldManagerOperator {
				t.Fatalf("status written by %q", mf.Manager)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("no managedFields entry for the status subresource")
	}
}

func TestCandidateOnlyGetsAContentNamedChild(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", nil, cnpSpec("api"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	want := rendered(t, mp).Candidate.Object.GetName()
	if !strings.HasPrefix(want, "api-nmt-c") {
		t.Fatalf("candidate name %q", want)
	}
	child := mustGetCilium(t, ns, want)
	if mp.Status.CandidateSince == nil || !mp.Status.CandidateSince.Equal(ptrTime(child.GetCreationTimestamp())) {
		t.Fatalf("candidateSince = %v, child creationTimestamp = %v", mp.Status.CandidateSince, child.GetCreationTimestamp())
	}
	if c := mp.Status.Children; len(c) != 1 || c[0].Role != v1alpha1.RoleCandidate || c[0].Name != want {
		t.Fatalf("children = %+v", c)
	}
	if _, err := getCilium(ns, "api"); !isNotFound(err) {
		t.Fatalf("candidate-only MP must not create a primary: %v", err)
	}
}

// Each candidate content is a new child created before the old one is
// deleted, so candidateSince is always the server's creationTimestamp.
func TestNewCandidateContentReplacesTheChild(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), cnpSpec("api"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	oldName := rendered(t, mp).Candidate.Object.GetName()
	oldSince := mp.Status.CandidateSince

	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Candidate = raw(t, embedded("CiliumNetworkPolicy", "api", cnpSpec("api-v2")))
	})
	mp = waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	newName := rendered(t, mp).Candidate.Object.GetName()
	if newName == oldName {
		t.Fatal("new content must give a new candidate name")
	}
	child := mustGetCilium(t, ns, newName)
	eventually(t, waitShort, func() error {
		if _, err := getCilium(ns, oldName); !isNotFound(err) {
			return errString("old candidate still exists")
		}
		return nil
	})
	mp = getMP(t, ns, "api")
	if mp.Status.CandidateSince == nil || !mp.Status.CandidateSince.Equal(ptrTime(child.GetCreationTimestamp())) {
		t.Fatalf("candidateSince = %v (was %v), new child created %v", mp.Status.CandidateSince, oldSince, child.GetCreationTimestamp())
	}
}

// Promotion: candidate moves to resource. The primary is updated through the
// probe, then the candidate is deleted.
func TestPromotionDeletesTheCandidateAfterThePrimaryUpdate(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), cnpSpec("api-v2"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	candName := rendered(t, mp).Candidate.Object.GetName()

	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = m.Spec.Candidate
		m.Spec.Candidate = nil
	})
	mp = waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	primary := mustGetCilium(t, ns, "api")
	sel := primary.Object["spec"].(map[string]any)["endpointSelector"].(map[string]any)["matchLabels"].(map[string]any)["app"]
	if sel != "api-v2" {
		t.Fatalf("primary selector = %v, want the promoted content", sel)
	}
	eventually(t, waitShort, func() error {
		if _, err := getCilium(ns, candName); !isNotFound(err) {
			return errString("candidate still exists after promotion")
		}
		return nil
	})
	if mp.Status.CandidateSince != nil {
		t.Fatal("candidateSince must clear when the candidate is gone")
	}
}

// status.appliedBy copies the annotations `nomo apply` writes. Consents are
// bound to content (design §16.3 items 3 and 4): status lists only those
// bound to the hash of the live spec, and none once the spec changes.
func TestAppliedByCopiedFromAnnotations(t *testing.T) {
	ns := newNamespace(t)
	planHash := strings.Repeat("0f", 32)
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) {
		// As `nomo apply` does: bind to the hash of the desired spec, computed
		// before the API server stores it. The narrowing entry approves other
		// content, as an entry kept from an earlier spec would, and must not
		// be listed.
		h, err := render.DesiredSpecHash(&m.Spec)
		if err != nil {
			t.Fatal(err)
		}
		bound, err := findings.BindConsents([]findings.Consent{findings.ConsentWidening, findings.ConsentAdopt}, h)
		if err != nil {
			t.Fatal(err)
		}
		bound = append(bound, findings.BoundConsent{Consent: findings.ConsentNarrowing, Hash: "sha256:" + strings.Repeat("ab", 32)})
		m.Annotations = map[string]string{
			v1alpha1.AnnotationAppliedBy: "alice",
			v1alpha1.AnnotationConsents:  findings.FormatConsentAnnotation(bound),
			v1alpha1.AnnotationPlanHash:  planHash,
		}
	})
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	ab := mp.Status.AppliedBy
	if ab == nil || ab.User != "alice" || !slices.Equal(ab.Consents, []string{"adopt", "widening"}) || ab.PlanHash != planHash {
		t.Fatalf("appliedBy = %+v", ab)
	}

	// An annotation change does not bump the generation; the
	// AnnotationChanged predicate must still trigger a reconcile.
	gen := mp.Generation
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) { m.Annotations[v1alpha1.AnnotationAppliedBy] = "bob" })
	eventually(t, waitShort, func() error {
		mp = getMP(t, ns, "api")
		if mp.Status.AppliedBy == nil || mp.Status.AppliedBy.User != "bob" {
			return errString("appliedBy not updated")
		}
		return nil
	})
	if mp.Generation != gen {
		t.Fatal("an annotation change must not bump the generation")
	}

	// A later spec change keeps the annotation, but its entries approved the
	// old content, so status lists no consent for the new generation.
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", cnpSpec("api-v2")))
	})
	eventually(t, waitShort, func() error {
		mp = getMP(t, ns, "api")
		if mp.Generation == gen || mp.Status.ObservedGeneration != mp.Generation {
			return errString("new generation not observed yet")
		}
		if ab := mp.Status.AppliedBy; ab == nil || ab.User != "bob" || len(ab.Consents) != 0 {
			return fmt.Errorf("appliedBy = %+v, want bob and no consents", ab)
		}
		return nil
	})
}

func TestInvalidSpecFromTheRenderer(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) {
		obj := embedded("CiliumNetworkPolicy", "api", cnpSpec("api"))
		obj["metadata"].(map[string]any)["finalizers"] = []any{"example.com/hold"}
		m.Spec.Resource = raw(t, obj)
	})
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)
	if r := condition(mp, v1alpha1.ConditionReady); r.Reason != v1alpha1.ReasonNotApplied {
		t.Fatalf("Ready = %+v", r)
	}
	if mp.Status.LastFailure == nil || mp.Status.LastFailure.Reason != v1alpha1.ReasonInvalidSpec || mp.Status.LastFailure.Generation != mp.Generation {
		t.Fatalf("lastFailure = %+v", mp.Status.LastFailure)
	}
	if _, err := getCilium(ns, "api"); !isNotFound(err) {
		t.Fatalf("an invalid spec must not create a child: %v", err)
	}
}

// ShadowUnsafe (design §16.3 item 8): when Cilium would force
// enableDefaultDeny to true, no candidate is written and an existing one is
// deleted, because it would enforce. A setting that is false, missing or not
// a boolean counts as unsafe.
func TestShadowUnsafeRemovesTheCandidate(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"false", "false"},
		{"missing", ""}, // setCiliumConfig deletes the key
		{"not a boolean", "maybe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns := newNamespace(t)
			createMP(t, ns, "api", cnpSpec("api"), cnpSpec("api-v2"))
			mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
			candName := rendered(t, mp).Candidate.Object.GetName()
			mustGetCilium(t, ns, candName)

			restore := setCiliumConfig(t, "enable-non-default-deny-policies", tc.value)
			defer restore()
			touch(t, ns, "api")
			mp = waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonShadowUnsafe)
			waitGone(t, ns, candName)
			if _, err := getCilium(ns, "api"); err != nil {
				t.Fatalf("the primary stays: %v", err)
			}
			for _, c := range mp.Status.Children {
				if c.Role == v1alpha1.RoleCandidate {
					t.Fatalf("no candidate child may be recorded: %+v", c)
				}
			}
			if mp.Status.CandidateSince != nil {
				t.Fatal("candidateSince must clear")
			}
			if got := listOwned(t, ns, ns+".api"); len(got) != 1 || got[0] != "api" {
				t.Fatalf("owned children = %v, want only the primary", got)
			}
		})
	}
}

// An unsafe candidate does not wait for the primary (design §16.3 item 8).
// Make before break keeps a stale child while the primary is held, here by
// an update Cilium rejected, which stays held until the policy changes.
func TestShadowUnsafeDoesNotWaitForAHeldPrimary(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), cnpSpec("api-v2"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	candName := rendered(t, mp).Candidate.Object.GetName()
	mustGetCilium(t, ns, candName)

	bad := cnpSpec("api-v3")
	bad["description"] = "invalid"
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", bad))
	})
	waitCondition(t, ns, "api", v1alpha1.ConditionAccepted, metav1.ConditionFalse, v1alpha1.ReasonChildInvalid)
	mustGetCilium(t, ns, candName)

	restore := setCiliumConfig(t, "enable-non-default-deny-policies", "false")
	defer restore()
	touch(t, ns, "api")
	waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonShadowUnsafe)
	waitGone(t, ns, candName)
	primary := mustGetCilium(t, ns, "api")
	if app, _, _ := unstructured.NestedString(primary.Object, "spec", "endpointSelector", "matchLabels", "app"); app != "api" {
		t.Fatalf("the held primary must keep its content: app=%q", app)
	}
}

// The InvalidSpec and ProtectedNamespace exits return before cleanup, and
// they end every pass while the spec stays invalid or the override stays
// missing. An unsafe candidate must still go (design §16.3 item 8), as it
// does when cilium-config cannot be read; the primary stays.
func TestShadowUnsafeWhileBlocked(t *testing.T) {
	for _, tc := range []struct {
		name, ns, policy, reason string
		create                   func(*v1alpha1.ManagedPolicy)
		block                    func(*testing.T, *v1alpha1.ManagedPolicy)
	}{
		{
			name: "invalid spec", policy: "api", reason: v1alpha1.ReasonInvalidSpec,
			create: func(*v1alpha1.ManagedPolicy) {},
			block: func(t *testing.T, m *v1alpha1.ManagedPolicy) {
				obj := embedded("CiliumNetworkPolicy", m.Name, cnpSpec("api"))
				obj["metadata"].(map[string]any)["finalizers"] = []any{"example.com/hold"}
				m.Spec.Resource = raw(t, obj)
			},
		},
		{
			// kube-system is protected (the Cilium namespace). The override
			// lets the children be written; removing it blocks the policy.
			name: "protected namespace", ns: ciliumNS, policy: "shadow-prot", reason: v1alpha1.ReasonProtectedNamespace,
			create: func(m *v1alpha1.ManagedPolicy) {
				m.Annotations = map[string]string{v1alpha1.AnnotationAllowProtected: "true"}
			},
			block: func(_ *testing.T, m *v1alpha1.ManagedPolicy) {
				delete(m.Annotations, v1alpha1.AnnotationAllowProtected)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ns := tc.ns
			if ns == "" {
				ns = newNamespace(t)
			} else {
				// A fixed name in a shared namespace: remove it, so the
				// suite can run again in the same process.
				t.Cleanup(func() { removeMP(t, ns, tc.policy) })
			}
			createMP(t, ns, tc.policy, cnpSpec("api"), cnpSpec("api-v2"), tc.create)
			mp := waitCondition(t, ns, tc.policy, v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
			candName := ""
			for _, c := range mp.Status.Children {
				if c.Role == v1alpha1.RoleCandidate {
					candName = c.Name
				}
			}
			if candName == "" {
				t.Fatalf("no candidate recorded: %+v", mp.Status.Children)
			}
			mustGetCilium(t, ns, candName)

			updateMP(t, ns, tc.policy, func(m *v1alpha1.ManagedPolicy) { tc.block(t, m) })
			waitCondition(t, ns, tc.policy, v1alpha1.ConditionApplied, metav1.ConditionFalse, tc.reason)
			if _, err := getCilium(ns, candName); err != nil {
				t.Fatalf("while candidates are safe, a blocked policy keeps its candidate: %v", err)
			}

			restore := setCiliumConfig(t, "enable-non-default-deny-policies", "false")
			defer restore()
			touch(t, ns, tc.policy)
			waitGone(t, ns, candName)
			if _, err := getCilium(ns, tc.policy); err != nil {
				t.Fatalf("the primary stays: %v", err)
			}
			if c := condition(getMP(t, ns, tc.policy), v1alpha1.ConditionApplied); c == nil || c.Reason != tc.reason {
				t.Fatalf("Applied = %+v, want reason %s", c, tc.reason)
			}
		})
	}
}

// A primary the operator created reads Pending until Cilium writes Valid
// (here the validator is paused). Its content is not held in the probe flow,
// so a hand edit of it is drift, as for a child Cilium never validated (the
// decision table in the M0.03 plan): drift: Report reports it, leaves the
// child alone and creates no probe.
func TestHandEditOfAPendingPrimaryIsDrift(t *testing.T) {
	// Taking the lock waits out a validation in flight, as T9's
	// fakeValidator.pause does.
	validator.mu.Lock()
	validator.paused.Store(true)
	validator.mu.Unlock()
	defer validator.paused.Store(false)

	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) { m.Spec.Drift = v1alpha1.DriftReport })
	waitCondition(t, ns, "api", v1alpha1.ConditionAccepted, metav1.ConditionUnknown, v1alpha1.ReasonPending)

	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, "api")
		if err != nil {
			return err
		}
		u.Object["spec"] = cnpSpec("hand-edited")
		return k8s.Update(context.Background(), u)
	})
	waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionTrue, v1alpha1.ReasonDriftDetected)
	if _, err := getCilium(ns, render.ProbeName("api")); !isNotFound(err) {
		t.Fatalf("a hand edit is not an update, so no probe may be created: %v", err)
	}
	child := mustGetCilium(t, ns, "api")
	if app, _, _ := unstructured.NestedString(child.Object, "spec", "endpointSelector", "matchLabels", "app"); app != "hand-edited" {
		t.Fatalf("drift: Report must leave the child alone: app=%q", app)
	}
}

// A primary the operator created reads Invalid once Cilium writes Valid=False
// on it. That content was written, not held in the probe flow, so a hand
// edit of it is drift as well: drift: Report reports it, leaves the child
// alone and creates no probe.
func TestHandEditOfAnInvalidPrimaryIsDrift(t *testing.T) {
	ns := newNamespace(t)
	bad := cnpSpec("api")
	bad["description"] = "invalid"
	createMP(t, ns, "api", bad, nil, func(m *v1alpha1.ManagedPolicy) { m.Spec.Drift = v1alpha1.DriftReport })
	waitCondition(t, ns, "api", v1alpha1.ConditionAccepted, metav1.ConditionFalse, v1alpha1.ReasonChildInvalid)

	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, "api")
		if err != nil {
			return err
		}
		u.Object["spec"] = cnpSpec("hand-edited")
		return k8s.Update(context.Background(), u)
	})
	waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionTrue, v1alpha1.ReasonDriftDetected)
	if _, err := getCilium(ns, render.ProbeName("api")); !isNotFound(err) {
		t.Fatalf("a hand edit is not an update, so no probe may be created: %v", err)
	}
	child := mustGetCilium(t, ns, "api")
	if app, _, _ := unstructured.NestedString(child.Object, "spec", "endpointSelector", "matchLabels", "app"); app != "hand-edited" {
		t.Fatalf("drift: Report must leave the child alone: app=%q", app)
	}
}

// Content the operator wrote earlier goes through the probe flow like any
// other once it is rendered again. The primary is created with H1 (Pending:
// the validator is paused), the policy moves to H2 (probe pending, child
// held), the child is hand-edited and the policy moves back to H1. The probe
// for H1 must go on instead of the difference being taken for drift, and
// once Cilium validates it the child gets H1, under drift: Report too,
// because this is an update.
func TestRevertedContentIsProbedNotDrift(t *testing.T) {
	// Taking the lock waits out a validation in flight, as T9's
	// fakeValidator.pause does.
	validator.mu.Lock()
	validator.paused.Store(true)
	validator.mu.Unlock()
	defer validator.paused.Store(false)

	ns := newNamespace(t)
	waitProbeFor := func(hash string) {
		t.Helper()
		eventually(t, waitShort, func() error {
			u, err := getCilium(ns, render.ProbeName("api"))
			if err != nil {
				return err
			}
			if got := u.GetAnnotations()[AnnotationProbeFor]; got != hash {
				return fmt.Errorf("probe is for %q, want %q", got, hash)
			}
			return nil
		})
	}
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) { m.Spec.Drift = v1alpha1.DriftReport })
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionAccepted, metav1.ConditionUnknown, v1alpha1.ReasonPending)
	h1 := rendered(t, mp).Primary.RenderedHash

	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", cnpSpec("api-v2")))
	})
	waitProbeFor(rendered(t, getMP(t, ns, "api")).Primary.RenderedHash)

	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, "api")
		if err != nil {
			return err
		}
		u.Object["spec"] = cnpSpec("hand-edited")
		return k8s.Update(context.Background(), u)
	})
	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", cnpSpec("api")))
	})
	waitProbeFor(h1)

	validator.paused.Store(false)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	child := mustGetCilium(t, ns, "api")
	if app, _, _ := unstructured.NestedString(child.Object, "spec", "endpointSelector", "matchLabels", "app"); app != "api" {
		t.Fatalf("the validated H1 must be written: app=%q", app)
	}
	waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionFalse, v1alpha1.ReasonNoDrift)
}

// Reverting a held update leaves the live primary holding the rendered
// content, so nothing is held in the probe flow any more. The primary is
// created with H1 (Pending: the validator is paused), the policy moves to H2
// (probe pending, child held) and back to H1 (the probe goes, nothing is
// written). A hand edit after that is drift: drift: Report reports it,
// creates no probe and leaves the child alone, also once Cilium validates.
func TestHandEditAfterARevertIsDrift(t *testing.T) {
	// Taking the lock waits out a validation in flight, as T9's
	// fakeValidator.pause does.
	validator.mu.Lock()
	validator.paused.Store(true)
	validator.mu.Unlock()
	defer validator.paused.Store(false)

	ns := newNamespace(t)
	probe := render.ProbeName("api")
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) { m.Spec.Drift = v1alpha1.DriftReport })
	waitCondition(t, ns, "api", v1alpha1.ConditionAccepted, metav1.ConditionUnknown, v1alpha1.ReasonPending)

	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", cnpSpec("api-v2")))
	})
	h2 := rendered(t, getMP(t, ns, "api")).Primary.RenderedHash
	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, probe)
		if err != nil {
			return err
		}
		if got := u.GetAnnotations()[AnnotationProbeFor]; got != h2 {
			return fmt.Errorf("probe is for %q, want %q", got, h2)
		}
		return nil
	})

	updateMP(t, ns, "api", func(m *v1alpha1.ManagedPolicy) {
		m.Spec.Resource = raw(t, embedded("CiliumNetworkPolicy", "api", cnpSpec("api")))
	})
	waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionTrue, v1alpha1.ReasonApplied)
	waitGone(t, ns, probe)

	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, "api")
		if err != nil {
			return err
		}
		u.Object["spec"] = cnpSpec("hand-edited")
		return k8s.Update(context.Background(), u)
	})
	waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionTrue, v1alpha1.ReasonDriftDetected)
	if _, err := getCilium(ns, probe); !isNotFound(err) {
		t.Fatalf("a hand edit is not an update, so no probe may be created: %v", err)
	}

	// Once Cilium has validated the hand-edited child, a few more passes
	// must still leave it alone and create no probe.
	validator.paused.Store(false)
	eventually(t, waitShort, func() error {
		if c := validCondition(mustGetCilium(t, ns, "api")); c == nil || c.Status != metav1.ConditionTrue {
			return fmt.Errorf("the child has no Valid=True yet: %+v", c)
		}
		return nil
	})
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if _, err := getCilium(ns, probe); !isNotFound(err) {
			t.Fatalf("a hand edit is not an update, so no probe may be created: %v", err)
		}
		child := mustGetCilium(t, ns, "api")
		if app, _, _ := unstructured.NestedString(child.Object, "spec", "endpointSelector", "matchLabels", "app"); app != "hand-edited" {
			t.Fatalf("drift: Report must leave the child alone: app=%q", app)
		}
	}
	waitCondition(t, ns, "api", v1alpha1.ConditionDrifted, metav1.ConditionTrue, v1alpha1.ReasonDriftDetected)
}

// A cilium-config the operator cannot read makes candidates unsafe too
// (design §16.3 item 8). A Forbidden read is unreadable at once (T3), so the
// candidate goes at once; the rest of the pass waits for facts it can trust,
// so the primary stays. Once cilium-config reads as shadow-safe again, the
// candidate comes back.
func TestUnreadableCiliumConfigRemovesTheCandidate(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), cnpSpec("api-v2"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	candName := rendered(t, mp).Candidate.Object.GetName()
	mustGetCilium(t, ns, candName)

	configFault.Store(true)
	defer configFault.Store(false)
	touch(t, ns, "api")
	waitGone(t, ns, candName)
	if _, err := getCilium(ns, "api"); err != nil {
		t.Fatalf("the primary stays: %v", err)
	}

	configFault.Store(false)
	touch(t, ns, "api")
	mustGetCilium(t, ns, candName)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
}

// A cilium-config read that fails for a short while with anything but
// NotFound or Forbidden (here a server timeout) keeps the candidate (T3): the
// pass is retried with back-off and deletes nothing until reads have failed
// without a break for more than ciliumConfigGrace, 2 minutes, which this
// test never reaches. A recreated candidate would restart candidateSince.
func TestTransientCiliumConfigErrorKeepsTheCandidate(t *testing.T) {
	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), cnpSpec("api-v2"))
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	candName := rendered(t, mp).Candidate.Object.GetName()
	cand := mustGetCilium(t, ns, candName)

	before := configFailures.Load()
	configTimeout.Store(true)
	defer configTimeout.Store(false)
	touch(t, ns, "api")
	// The back-off starts at 5 ms, so three failed passes take well under a
	// second. A pass that deleted the candidate would have done so by then.
	eventually(t, waitShort, func() error {
		if n := configFailures.Load() - before; n < 3 {
			return fmt.Errorf("%d failed cilium-config reads, want 3", n)
		}
		return nil
	})
	if u, err := getCilium(ns, candName); err != nil || u.GetUID() != cand.GetUID() {
		t.Fatalf("a short cilium-config failure must keep the candidate: err = %v", err)
	}
}
