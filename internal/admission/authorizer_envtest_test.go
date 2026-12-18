//go:build envtest

package admission

import (
	"context"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/render"
)

func TestAuthorizerAppliedBy(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	alice := as(t, userAlice)
	mustAllow(t, alice.Create(ctx, newMP(nsShop, "ab-ok", nil, cnp("ab-ok"), appliedBy(userAlice))))
	mustDeny(t, alice.Create(ctx, newMP(nsShop, "ab-other", nil, cnp("ab-other"), appliedBy(userBob))),
		PolicyAuthorizer, "applied-by must equal your username")
	mustDeny(t, alice.Create(ctx, newMP(nsShop, "ab-none", nil, cnp("ab-none"), nil)),
		PolicyAuthorizer, "applied-by must equal your username")

	// An edit of spec or annotations must carry the editor's name. The
	// consents value is the bound form nomo apply writes (M0.07).
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "ab-ok"}}
	get(t, mp)
	mp.Annotations[v1alpha1.AnnotationConsents] = boundConsents(t, &mp.Spec, findings.ConsentWidening)
	mustAllow(t, alice.Update(ctx, mp.DeepCopy()))
	get(t, mp)
	mp.Annotations[v1alpha1.AnnotationAppliedBy] = userBob
	mustDeny(t, alice.Update(ctx, mp), PolicyAuthorizer, "applied-by must equal your username")

	// No VAP reads the consents value (design §16.3 item 3). A spec change
	// that keeps the entry is admitted, and the entry stops matching: verify
	// honours, and status lists, only entries bound to the current spec;
	// plan and apply take consents only from --accept.
	get(t, mp)
	entries, err := findings.ParseConsentAnnotation(mp.Annotations[v1alpha1.AnnotationConsents])
	if err != nil {
		t.Fatal(err)
	}
	if got := findings.ConsentsFor(entries, specHash(t, &mp.Spec)); !slices.Equal(got, []findings.Consent{findings.ConsentWidening}) {
		t.Fatalf("before the change the live spec's consents are %v, want [widening]", got)
	}
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "ab-ok", "8443"))
	mustAllow(t, alice.Update(ctx, withAppliedBy(mp, userAlice)))
	get(t, mp)
	if got := findings.ConsentsFor(entries, specHash(t, &mp.Spec)); len(got) != 0 {
		t.Fatalf("an entry bound to the old spec still matches: %v", got)
	}

	// A label-only change is not checked.
	get(t, mp)
	mp.Labels = map[string]string{"team": "web"}
	mustAllow(t, as(t, userBob).Update(ctx, mp))
}

func TestAuthorizerCreateNeedsChildCreate(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	mustDeny(t, as(t, userBob).Create(ctx, newMP(nsShop, "bob-cand", nil, cnp("bob-cand"), appliedBy(userBob))),
		PolicyAuthorizer, "a new candidate child needs create")
	mustDeny(t, as(t, userBob).Create(ctx, newMP(nsShop, "bob-res", cnp("bob-res"), nil, appliedBy(userBob))),
		PolicyAuthorizer, "creating the spec.resource child needs create")
	mustAllow(t, as(t, userCarol).Create(ctx, newMP(nsShop, "carol-cand", nil, cnp("carol-cand"), appliedBy(userCarol))))
}

func TestAuthorizerPerChildVerbs(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	carol := as(t, userCarol)

	// Promotion moves candidate to resource: create the primary, delete the candidate.
	mustAllow(t, carol.Create(ctx, newMP(nsShop, "promo", nil, cnp("promo"), appliedBy(userCarol))))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "promo"}}
	get(t, mp)
	mp.Spec.Resource, mp.Spec.Candidate = mp.Spec.Candidate, nil
	mustDeny(t, carol.Update(ctx, mp.DeepCopy()), PolicyAuthorizer, "removing or replacing the candidate child needs delete")
	mustAllow(t, as(t, userAlice).Update(ctx, withAppliedBy(mp, userAlice)))

	// Changing the enforced resource needs update on the child.
	get(t, mp)
	mp.Spec.Resource = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "promo", "8080"))
	mustDeny(t, carol.Update(ctx, withAppliedBy(mp, userCarol)), PolicyAuthorizer, "changing spec.resource needs update")
	mustAllow(t, as(t, userAlice).Update(ctx, withAppliedBy(mp, userAlice)))

	// Adding a candidate next to the resource needs create; changing it needs create and delete.
	get(t, mp)
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "promo", "9090"))
	mustAllow(t, carol.Update(ctx, withAppliedBy(mp, userCarol)))
	get(t, mp)
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "promo", "9091"))
	mustDeny(t, carol.Update(ctx, withAppliedBy(mp, userCarol)), PolicyAuthorizer, "removing or replacing the candidate child needs delete")
}

func withAppliedBy(mp *v1alpha1.ManagedPolicy, username string) *v1alpha1.ManagedPolicy {
	c := mp.DeepCopy()
	if c.Annotations == nil {
		c.Annotations = map[string]string{}
	}
	c.Annotations[v1alpha1.AnnotationAppliedBy] = username
	return c
}

// specHash is render.DesiredSpecHash of spec, the hash each entry of the
// consents annotation names (design §16.3 items 3 and 4).
func specHash(t *testing.T, spec *v1alpha1.ManagedPolicySpec) string {
	t.Helper()
	h, err := render.DesiredSpecHash(spec)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// boundConsents is the consents annotation nomo apply writes (M0.07): every
// consent in cs bound to the hash of spec.
func boundConsents(t *testing.T, spec *v1alpha1.ManagedPolicySpec, cs ...findings.Consent) string {
	t.Helper()
	bs, err := findings.BindConsents(cs, specHash(t, spec))
	if err != nil {
		t.Fatal(err)
	}
	return findings.FormatConsentAnnotation(bs)
}

func TestAuthorizerDeleteAndOrphan(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	carol := as(t, userCarol)
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "del-me", cnp("del-me"), nil, appliedBy(userAlice))))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "del-me"}}

	mustDeny(t, carol.Delete(ctx, mp), PolicyAuthorizer, "deleting a policy deletes its children")
	mustDeny(t, carol.Delete(ctx, mp, client.PropagationPolicy(metav1.DeletePropagationBackground)),
		PolicyAuthorizer, "deleting a policy deletes its children")
	// An orphaning delete leaves the children enforcing, so MP delete is enough.
	mustAllow(t, carol.Delete(ctx, mp, client.PropagationPolicy(metav1.DeletePropagationOrphan)))

	// envtest has no garbage collector: the MP now waits with the orphan finalizer.
	get(t, mp)
	if mp.DeletionTimestamp == nil || len(mp.Finalizers) != 1 || mp.Finalizers[0] != "orphan" {
		t.Fatalf("expected a terminating MP with the orphan finalizer, got %v %v", mp.DeletionTimestamp, mp.Finalizers)
	}
	// Dropping the finalizer before the GC orphans the children would let it delete them.
	patch := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"finalizers":null}}`))
	mustDeny(t, carol.Patch(ctx, mp.DeepCopy(), patch), PolicyAuthorizer, "removing the orphan finalizer")
	mustAllow(t, as(t, saGC).Patch(ctx, mp.DeepCopy(), patch))

	// The deprecated orphanDependents option counts too; clients still send it.
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "del-me-2", cnp("del-me-2"), nil, appliedBy(userAlice))))
	yes := true
	orphanOpt := &metav1.DeleteOptions{OrphanDependents: &yes} //nolint:staticcheck // the deprecated field is what this case tests
	mustAllow(t, carol.Delete(ctx, &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "del-me-2"}},
		&client.DeleteOptions{Raw: orphanOpt}))

	// A user with child delete may delete normally.
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "del-me-3", cnp("del-me-3"), cnp("del-me-3"), appliedBy(userAlice))))
	mustAllow(t, as(t, userAlice).Delete(ctx, &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "del-me-3"}}))
}

func TestAuthorizerStatusOnlyByOperator(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "status-1", cnp("status-1"), nil, appliedBy(userAlice))))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "status-1"}}
	get(t, mp)
	mp.Status.ObservedGeneration = 1
	// The admin passes RBAC (system:masters), so only the VAP can refuse it.
	mustDeny(t, admin.Status().Update(ctx, mp.DeepCopy()), PolicyAuthorizer, "only the nomothetes operator ServiceAccount may write status")
	mustAllow(t, as(t, v1alpha1.OperatorUsername).Status().Update(ctx, mp))
}

func TestAuthorizerProtectedOverride(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	pam := as(t, userPam)
	allow := func(user string) map[string]string {
		return appliedBy(user, v1alpha1.AnnotationAllowProtected, "true")
	}
	mustAllow(t, pam.Create(ctx, newMP("kube-system", "dns-guard", cnp("dns-guard"), nil, allow(userPam))))
	// pam's override is limited to resourceName kube-system.
	mustDeny(t, pam.Create(ctx, newMP(v1alpha1.DefaultNamespace, "op-guard", cnp("op-guard"), nil, allow(userPam))),
		PolicyAuthorizer, "allow-protected needs the use verb")
	// A CMP needs the override without a resourceName.
	mustDeny(t, pam.Create(ctx, newCMP("world-guard", ccnp("world-guard"), nil, allow(userPam))),
		PolicyAuthorizer, "allow-protected needs the use verb")
	mustDeny(t, as(t, userAlice).Create(ctx, newMP(nsShop, "alice-prot", cnp("alice-prot"), nil, allow(userAlice))),
		PolicyAuthorizer, "allow-protected needs the use verb")
	// Without the annotation the authorizer does not care; the operator reports ProtectedNamespace.
	mustAllow(t, pam.Create(ctx, newMP(v1alpha1.DefaultNamespace, "op-plain", cnp("op-plain"), nil, appliedBy(userPam))))
}

func TestAuthorizerAdoption(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	ref := `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","namespace":"shop","name":"legacy-web","uid":"u-1"}`
	ann := func(user string) map[string]string { return appliedBy(user, v1alpha1.AnnotationAdopt, ref) }
	mustAllow(t, as(t, userAlice).Create(ctx, newMP(nsShop, "legacy-web", cnp("legacy-web"), nil, ann(userAlice))))
	mustDeny(t, as(t, userCarol).Create(ctx, newMP(nsShop, "legacy-api", nil, cnp("legacy-api"), ann(userCarol))),
		PolicyAuthorizer, "policy.nomothetes.io/adopt takes over an existing object")
}

func TestAuthorizerGitOpsAppliers(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	tenant := as(t, saTenant)
	// Files from Git carry no applied-by; the trail is Git.
	mustAllow(t, tenant.Create(ctx, newMP(nsShop, "git-web", cnp("git-web"), nil, nil)))
	// The tenant applier may write MPs in payments but not CNPs, so its MP is refused.
	mustDeny(t, tenant.Create(ctx, newMP(nsPayments, "git-pay", cnp("git-pay"), nil, nil)),
		PolicyAuthorizer, "creating the spec.resource child needs create")
	mustForbidRBAC(t, tenant.Create(ctx, newCMP("git-cluster", ccnp("git-cluster"), nil, nil)))
	// A cluster-admin applier passes every check: the authorizer is inert for it.
	adm := as(t, saAdmin)
	mustAllow(t, adm.Create(ctx, newMP(nsPayments, "git-pay", cnp("git-pay"), nil, nil)))
	mustAllow(t, adm.Create(ctx, newCMP("git-cluster", ccnp("git-cluster"), nil, nil)))
}

// TestAuthorizerLargestChange runs the most authorizer checks one request can
// need (6 of the 10000000 budget's ~28) and must be admitted.
func TestAuthorizerLargestChange(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	pam := as(t, userPam)
	ann := appliedBy(userPam, v1alpha1.AnnotationAllowProtected, "true",
		v1alpha1.AnnotationAdopt, `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","namespace":"kube-system","name":"big","uid":"u-1"}`)
	mustAllow(t, pam.Create(ctx, newMP("kube-system", "big", cnp("big"), policyMap("cilium.io/v2", "CiliumNetworkPolicy", "big", "81"), ann)))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "big"}}
	get(t, mp)
	mp.Spec.Resource = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "big", "82"))
	mp.Spec.Candidate = raw(policyMap("cilium.io/v2", "CiliumNetworkPolicy", "big", "83"))
	mp.Annotations[v1alpha1.AnnotationAdopt] = `{"apiVersion":"cilium.io/v2","kind":"CiliumNetworkPolicy","namespace":"kube-system","name":"big","uid":"u-2"}`
	mustAllow(t, pam.Update(ctx, mp))
}

// TestAuthorizerOwnerReferences: an ownerReference on a policy would let the
// garbage collector, a system deleter, delete it and its children once the
// owner is gone. Nobody may add one: not a tenant with every child verb, and
// not a cluster-admin GitOps applier, for whom the authorizer is otherwise inert.
func TestAuthorizerOwnerReferences(t *testing.T) {
	cleanSlate(t)
	ctx := context.Background()
	alice := as(t, userAlice)
	mustAllow(t, alice.Create(ctx, newMP(nsShop, "owned", cnp("owned"), nil, appliedBy(userAlice))))
	mp := &v1alpha1.ManagedPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: nsShop, Name: "owned"}}
	patch := client.RawPatch(types.MergePatchType,
		[]byte(`{"metadata":{"ownerReferences":[{"apiVersion":"v1","kind":"ConfigMap","name":"owner","uid":"u-owner"}]}}`))
	mustDeny(t, alice.Patch(ctx, mp, patch), PolicyAuthorizer, "an ownerReference on a ManagedPolicy")

	owned := newMP(nsShop, "owned-2", cnp("owned-2"), nil, nil)
	owned.OwnerReferences = []metav1.OwnerReference{{APIVersion: "v1", Kind: "ConfigMap", Name: "owner", UID: "u-owner"}}
	mustDeny(t, as(t, saAdmin).Create(ctx, owned), PolicyAuthorizer, "an ownerReference on a ManagedPolicy")
}
