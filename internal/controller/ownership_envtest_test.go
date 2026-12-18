//go:build envtest

package controller

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

func adoptAnnotation(t *testing.T, ns, name string, uid types.UID) string {
	t.Helper()
	s, err := v1alpha1.AdoptRef{APIVersion: "cilium.io/v2", Kind: "CiliumNetworkPolicy", Namespace: ns, Name: name, UID: string(uid)}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNameConflictLeavesTheObjectAlone(t *testing.T) {
	ns := newNamespace(t)
	existing := createCNP(t, ns, "api", cnpSpec("other"), nil)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonNameConflict)
	if !strings.Contains(condition(mp, v1alpha1.ConditionApplied).Message, v1alpha1.AnnotationAdopt) {
		t.Fatalf("message must say how to adopt: %q", condition(mp, v1alpha1.ConditionApplied).Message)
	}
	if mp.Status.LastFailure == nil || mp.Status.LastFailure.Reason != v1alpha1.ReasonNameConflict {
		t.Fatalf("lastFailure = %+v", mp.Status.LastFailure)
	}
	live := mustGetCilium(t, ns, "api")
	if live.GetGeneration() != existing.GetGeneration() || metav1.GetControllerOf(live) != nil || len(live.GetLabels()) != 0 {
		t.Fatal("a conflicting object must not be touched")
	}
}

func TestAdoptionNeedsTheAdoptableLabel(t *testing.T) {
	ns := newNamespace(t)
	existing := createCNP(t, ns, "api", cnpSpec("api"), map[string]string{"team": "payments"})
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) {
		m.Annotations = map[string]string{v1alpha1.AnnotationAdopt: adoptAnnotation(t, ns, "api", existing.GetUID())}
	})
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonNameConflict)
	if !strings.Contains(condition(mp, v1alpha1.ConditionApplied).Message, v1alpha1.LabelAdoptable) {
		t.Fatalf("message must name the missing label: %q", condition(mp, v1alpha1.ConditionApplied).Message)
	}

	// A human labels the object; the MP is retried on its next change.
	eventually(t, waitShort, func() error {
		u, err := getCilium(ns, "api")
		if err != nil {
			return err
		}
		labels := u.GetLabels()
		labels[v1alpha1.LabelAdoptable] = ns + ".api"
		u.SetLabels(labels)
		return k8s.Update(context.Background(), u)
	})
	touch(t, ns, "api")
	mp = waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)

	live := mustGetCilium(t, ns, "api")
	if ref := metav1.GetControllerOf(live); ref == nil || ref.UID != mp.UID {
		t.Fatalf("adopted object ownerReference = %+v", ref)
	}
	labels := live.GetLabels()
	if labels[v1alpha1.LabelManagedBy] != v1alpha1.LabelManagedByValue || labels[v1alpha1.LabelOwner] != ns+".api" {
		t.Fatalf("adopted labels = %v", labels)
	}
	if _, ok := labels[v1alpha1.LabelAdoptable]; ok {
		t.Fatal("adoption removes the adoptable label")
	}
	if labels["team"] != "payments" {
		t.Fatal("adoption keeps the object's other labels")
	}
	if live.GetUID() != existing.GetUID() {
		t.Fatal("adoption must keep the object, not recreate it")
	}
}

func TestAdoptionNeedsTheAnnotation(t *testing.T) {
	ns := newNamespace(t)
	createCNP(t, ns, "api", cnpSpec("api"), map[string]string{v1alpha1.LabelAdoptable: ns + ".api"})
	createMP(t, ns, "api", cnpSpec("api"), nil)
	waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonNameConflict)
}

func TestAdoptionRefusesAnotherController(t *testing.T) {
	ns := newNamespace(t)
	other := createMP(t, ns, "other", cnpSpec("other"), nil)
	u := createCNP(t, ns, "api", cnpSpec("api"), map[string]string{v1alpha1.LabelAdoptable: ns + ".api"})
	// The fake validator writes status meanwhile: re-read and retry on a
	// conflict.
	eventually(t, waitShort, func() error {
		live, err := getCilium(ns, "api")
		if err != nil {
			return err
		}
		live.SetOwnerReferences([]metav1.OwnerReference{{
			APIVersion: v1alpha1.GroupVersion.String(), Kind: v1alpha1.KindManagedPolicy,
			Name: other.Name, UID: other.UID, Controller: ptr.To(true),
		}})
		return k8s.Update(context.Background(), live)
	})
	createMP(t, ns, "api", cnpSpec("api"), nil, func(m *v1alpha1.ManagedPolicy) {
		m.Annotations = map[string]string{v1alpha1.AnnotationAdopt: adoptAnnotation(t, ns, "api", u.GetUID())}
	})
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonNameConflict)
	if !strings.Contains(condition(mp, v1alpha1.ConditionApplied).Message, "another owner") {
		t.Fatalf("message = %q", condition(mp, v1alpha1.ConditionApplied).Message)
	}
}

// checkStrictRejection fails the test unless the Applied message comes from
// the API server's Strict rejection of the dry run. Without
// fieldValidation=Strict the default (Warn) also gives ApplyFailed naming the
// field, through checkResult's "API server warning:" path, so naming the
// field alone does not show that Strict was sent.
func checkStrictRejection(t *testing.T, mp *v1alpha1.ManagedPolicy) {
	t.Helper()
	msg := condition(mp, v1alpha1.ConditionApplied).Message
	if !strings.Contains(msg, `strict decoding error: unknown field "spec.bogus"`) || strings.Contains(msg, "API server warning") {
		t.Fatalf("message must be the Strict rejection naming the field, not a warning: %q", msg)
	}
}

func TestStrictRejectsAnUnknownFieldOnCreate(t *testing.T) {
	ns := newNamespace(t)
	spec := cnpSpec("api")
	spec["bogus"] = true
	createMP(t, ns, "api", spec, nil)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonApplyFailed)
	checkStrictRejection(t, mp)
	if _, err := getCilium(ns, "api"); !isNotFound(err) {
		t.Fatal("nothing may be created")
	}
}

func TestStrictRejectsAnUnknownFieldOnUpdate(t *testing.T) {
	ns := newNamespace(t)
	before := readyPrimary(t, ns)
	spec := cnpSpec("api-v2")
	spec["bogus"] = true
	setResource(t, ns, spec)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonApplyFailed)
	checkStrictRejection(t, mp)
	if after := mustGetCilium(t, ns, "api"); after.GetGeneration() != before.GetGeneration() {
		t.Fatal("a rejected update must not touch the child")
	}
}

// A request that draws an API warning is ApplyFailed (design §3 step 4). A
// deprecated CRD version makes the API server warn on every write.
func TestAPIWarningIsApplyFailed(t *testing.T) {
	setDeprecated := func(on bool) {
		eventually(t, waitShort, func() error {
			crd := &apiextensionsv1.CustomResourceDefinition{}
			if err := k8s.Get(context.Background(), client.ObjectKey{Name: "ciliumnetworkpolicies.cilium.io"}, crd); err != nil {
				return err
			}
			crd.Spec.Versions[0].Deprecated = on
			return k8s.Update(context.Background(), crd)
		})
	}
	setDeprecated(true)
	restored := false
	defer func() {
		if !restored {
			setDeprecated(false)
		}
	}()

	ns := newNamespace(t)
	createMP(t, ns, "api", cnpSpec("api"), nil)
	mp := waitCondition(t, ns, "api", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonApplyFailed)
	if msg := condition(mp, v1alpha1.ConditionApplied).Message; !strings.Contains(msg, "API server warning") || !strings.Contains(msg, "deprecated") {
		t.Fatalf("message = %q", msg)
	}
	if _, err := getCilium(ns, "api"); !isNotFound(err) {
		t.Fatal("a warned dry-run must stop the create")
	}

	setDeprecated(false)
	restored = true
	// Wait until writes are clean again, so later tests see no warning.
	eventually(t, waitShort, func() error {
		touch(t, ns, "api")
		mp := getMP(t, ns, "api")
		if c := condition(mp, v1alpha1.ConditionReady); c == nil || c.Status != metav1.ConditionTrue {
			return fmt.Errorf("Ready = %+v", c)
		}
		return nil
	})
}

func TestProtectedNamespaceNeedsTheOverride(t *testing.T) {
	ns := "kube-system"
	t.Cleanup(func() { removeMP(t, ns, "prot") }) // a fixed name in a shared namespace
	createMP(t, ns, "prot", cnpSpec("prot"), nil)
	waitCondition(t, ns, "prot", v1alpha1.ConditionApplied, metav1.ConditionFalse, v1alpha1.ReasonProtectedNamespace)
	if _, err := getCilium(ns, "prot"); !isNotFound(err) {
		t.Fatal("no child in a protected namespace without the override")
	}
	updateMP(t, ns, "prot", func(m *v1alpha1.ManagedPolicy) {
		m.Annotations = map[string]string{v1alpha1.AnnotationAllowProtected: "true"}
	})
	waitCondition(t, ns, "prot", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	if v := mustGetCilium(t, ns, "prot").GetLabels()[v1alpha1.LabelProtected]; v != "true" {
		t.Fatalf("protected label = %q, want the mirrored override", v)
	}
}

func TestDeleteAddsNoFinalizer(t *testing.T) {
	ns := newNamespace(t)
	mp := createMP(t, ns, "api", cnpSpec("api"), nil)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	if len(getMP(t, ns, "api").Finalizers) != 0 {
		t.Fatal("the operator must not add finalizers")
	}
	if err := k8s.Delete(context.Background(), mp); err != nil {
		t.Fatal(err)
	}
	eventually(t, waitShort, func() error {
		err := k8s.Get(context.Background(), client.ObjectKeyFromObject(mp), &v1alpha1.ManagedPolicy{})
		if !isNotFound(err) {
			return fmt.Errorf("MP still exists: %v", err)
		}
		return nil
	})
	// envtest runs no garbage collector: the child stays, carrying the
	// controller ownerReference GC acts on in a real cluster.
	child := mustGetCilium(t, ns, "api")
	if ref := metav1.GetControllerOf(child); ref == nil || ref.UID != mp.UID {
		t.Fatalf("child ownerReference = %+v", ref)
	}
}

func TestOrphanDeleteIsLeftToTheGarbageCollector(t *testing.T) {
	ns := newNamespace(t)
	mp := createMP(t, ns, "api", cnpSpec("api"), nil)
	waitCondition(t, ns, "api", v1alpha1.ConditionReady, metav1.ConditionTrue, v1alpha1.ReasonReady)
	child := mustGetCilium(t, ns, "api")
	if err := k8s.Delete(context.Background(), mp, client.PropagationPolicy(metav1.DeletePropagationOrphan)); err != nil {
		t.Fatal(err)
	}
	// On a live MP this hand edit is drift and would be corrected.
	editCNPSpec(t, ns, "api", cnpSpec("edited"))
	// The API server adds the orphan finalizer; only the GC removes it.
	time.Sleep(time.Second)
	got := getMP(t, ns, "api")
	if got.DeletionTimestamp == nil || len(got.Finalizers) != 1 || got.Finalizers[0] != metav1.FinalizerOrphanDependents {
		t.Fatalf("deleting MP = %v %v", got.DeletionTimestamp, got.Finalizers)
	}
	if after := mustGetCilium(t, ns, "api"); selectorApp(after) != "edited" || after.GetGeneration() != child.GetGeneration()+1 {
		t.Fatal("the operator must not touch children of a deleting MP")
	}
}
