//go:build envtest

package admission

import (
	"context"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
)

// ownerMP creates an MP as pam and returns it with its uid.
func ownerMP(t *testing.T, ns, name string) *v1alpha1.ManagedPolicy {
	t.Helper()
	mp := newMP(ns, name, nil, cnp(name), appliedBy(userPam))
	mustAllow(t, as(t, userPam).Create(context.Background(), mp))
	return mp
}

func TestChildrenGuardOperator(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, nsShop, "owner-a")

	mustAllow(t, op.Create(ctx, childOf(owner, "owner-a-nmt-c111111")))

	noRef := childOf(owner, "owner-a-noref")
	noRef.SetOwnerReferences(nil)
	mustDeny(t, op.Create(ctx, noRef), PolicyChildrenGuard, "operator writes need app.kubernetes.io/managed-by=nomothetes")

	wrongOwner := childOf(owner, "owner-a-wrong")
	wrongOwner.SetLabels(map[string]string{v1alpha1.LabelManagedBy: "nomothetes", v1alpha1.LabelOwner: "shop.someone-else"})
	mustDeny(t, op.Create(ctx, wrongOwner), PolicyChildrenGuard, "operator writes need")

	noManaged := childOf(owner, "owner-a-nolabel")
	noManaged.SetLabels(map[string]string{v1alpha1.LabelOwner: "shop.owner-a"})
	mustDeny(t, op.Create(ctx, noManaged), PolicyChildrenGuard, "operator writes need")

	// testCfg leaves the cluster-scoped family off.
	cmp := newCMP("owner-c", nil, ccnp("owner-c"), nil)
	mustAllow(t, as(t, saAdmin).Create(ctx, cmp)) // a GitOps applier: no applied-by needed
	mustDeny(t, op.Create(ctx, childOf(cmp, "owner-c")), PolicyChildrenGuard, "only kinds of enabled families")

	// Updates of its own children, by the same controller uid.
	live := childOf(owner, "owner-a-nmt-c111111")
	get(t, live)
	live.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}}
	mustAllow(t, op.Update(ctx, live))
	moved := childOf(ownerMP(t, nsShop, "owner-a2"), "owner-a-nmt-c111111")
	moved.SetResourceVersion(live.GetResourceVersion())
	mustDeny(t, op.Update(ctx, moved), PolicyChildrenGuard, "may update only its own children")

	// Not someone else's object, and not a re-parenting.
	stranger := cnpObject(nsShop, "stranger", nil)
	mustAllow(t, as(t, userAlice).Create(ctx, stranger))
	taken := childOf(owner, "stranger")
	taken.SetResourceVersion(stranger.GetResourceVersion())
	mustDeny(t, op.Update(ctx, taken), PolicyChildrenGuard, "may update only its own children")
	mustDeny(t, op.Delete(ctx, cnpObject(nsShop, "stranger", nil)), PolicyChildrenGuard, "may delete only objects labelled")

	mustAllow(t, op.Delete(ctx, childOf(owner, "owner-a-nmt-c111111")))
}

func TestChildrenGuardOperatorProtectedNamespace(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, "kube-system", "ks-owner")
	mustDeny(t, op.Create(ctx, childOf(owner, "ks-owner")), PolicyChildrenGuard, "in a protected namespace")
	c := childOf(owner, "ks-owner")
	labels := c.GetLabels()
	labels[v1alpha1.LabelProtected] = "true"
	c.SetLabels(labels)
	mustAllow(t, op.Create(ctx, c))

	// Adoption is an update, and needs the label too.
	legacy := ownerMP(t, "kube-system", "ks-legacy")
	mustAllow(t, as(t, userPam).Create(ctx, cnpObject("kube-system", "ks-legacy", map[string]string{v1alpha1.LabelAdoptable: "kube-system.ks-legacy"})))
	live := cnpObject("kube-system", "ks-legacy", nil)
	get(t, live)
	adopted := childOf(legacy, "ks-legacy")
	adopted.SetResourceVersion(live.GetResourceVersion())
	mustDeny(t, op.Update(ctx, adopted.DeepCopy()), PolicyChildrenGuard, "in a protected namespace")
	labels = adopted.GetLabels()
	labels[v1alpha1.LabelProtected] = "true"
	adopted.SetLabels(labels)
	mustAllow(t, op.Update(ctx, adopted))
}

func TestChildrenGuardAdoption(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, nsShop, "legacy-db")

	mustAllow(t, as(t, userAlice).Create(ctx, cnpObject(nsShop, "legacy-db", map[string]string{v1alpha1.LabelAdoptable: "shop.legacy-db"})))
	adopted := childOf(owner, "legacy-db")
	live := cnpObject(nsShop, "legacy-db", nil)
	get(t, live)
	adopted.SetResourceVersion(live.GetResourceVersion())
	mustAllow(t, op.Update(ctx, adopted))

	mustAllow(t, as(t, userAlice).Create(ctx, cnpObject(nsShop, "legacy-cache", map[string]string{v1alpha1.LabelAdoptable: "shop.other"})))
	wrong := childOf(owner, "legacy-cache")
	live = cnpObject(nsShop, "legacy-cache", nil)
	get(t, live)
	wrong.SetResourceVersion(live.GetResourceVersion())
	mustDeny(t, op.Update(ctx, wrong), PolicyChildrenGuard, "may update only its own children")
}

func TestChildrenGuardHumans(t *testing.T) {
	ctx := context.Background()
	alice := as(t, userAlice)
	owner := ownerMP(t, nsShop, "owner-h")
	mustAllow(t, as(t, v1alpha1.OperatorUsername).Create(ctx, childOf(owner, "owner-h")))

	// Edits and deletes of a managed child, by a tenant and by cluster-admin.
	for _, c := range []client.Client{alice, admin} {
		live := childOf(owner, "owner-h")
		get(t, live)
		live.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{}}
		mustDeny(t, c.Update(ctx, live), PolicyChildrenGuard, "change its ManagedPolicy or ClusterManagedPolicy instead")
		mustDeny(t, c.Delete(ctx, childOf(owner, "owner-h")), PolicyChildrenGuard, "delete its ManagedPolicy or ClusterManagedPolicy instead")
	}
	// Removing managed-by is an edit of a managed child.
	live := childOf(owner, "owner-h")
	get(t, live)
	live.SetLabels(nil)
	mustDeny(t, alice.Update(ctx, live), PolicyChildrenGuard, "change its ManagedPolicy")

	// Adding managed-by=nomothetes, on create or on update.
	mustDeny(t, alice.Create(ctx, cnpObject(nsShop, "fake-child", map[string]string{v1alpha1.LabelManagedBy: "nomothetes"})),
		PolicyChildrenGuard, "only the nomothetes operator may set app.kubernetes.io/managed-by=nomothetes")
	mustAllow(t, alice.Create(ctx, cnpObject(nsShop, "helm-made", map[string]string{v1alpha1.LabelManagedBy: "Helm"})))
	own := cnpObject(nsShop, "helm-made", nil)
	get(t, own)
	own.SetLabels(map[string]string{v1alpha1.LabelManagedBy: "nomothetes"})
	mustDeny(t, alice.Update(ctx, own), PolicyChildrenGuard, "only the nomothetes operator may set")

	// A reference to a ManagedPolicy is the operator's.
	ref := cnpObject(nsShop, "fake-owned", nil)
	ref.SetOwnerReferences(childOf(owner, "x").GetOwnerReferences())
	mustDeny(t, alice.Create(ctx, ref), PolicyChildrenGuard, "only the nomothetes operator may add an ownerReference")
}

func TestChildrenGuardReservedNamesAndTags(t *testing.T) {
	ctx := context.Background()
	const msg = "reserved for the nomothetes operator"
	mustDeny(t, admin.Create(ctx, cnpObject(nsShop, "nmt-visibility", nil)), PolicyChildrenGuard, msg)
	mustDeny(t, admin.Create(ctx, cnpObject(nsShop, "web-nmt-c123abc", nil)), PolicyChildrenGuard, msg)

	gen := cnpObject(nsShop, "", nil)
	gen.SetGenerateName("nmt-")
	mustDeny(t, admin.Create(ctx, gen), PolicyChildrenGuard, msg)

	logged := cnpObject(nsShop, "logged", nil)
	logged.Object["spec"].(map[string]any)["log"] = map[string]any{"value": "nmt:c:12345678"}
	mustDeny(t, admin.Create(ctx, logged), PolicyChildrenGuard, msg)

	multi := cnpObject(nsShop, "multi", nil)
	delete(multi.Object, "spec")
	multi.Object["specs"] = []any{
		map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{map[string]any{}}},
		map[string]any{"endpointSelector": map[string]any{}, "egress": []any{map[string]any{}}, "log": map[string]any{"value": "nmt:x"}},
	}
	mustDeny(t, admin.Create(ctx, multi), PolicyChildrenGuard, msg)

	tp := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicy",
		"metadata": map[string]any{"name": "file-monitor"},
		"spec": map[string]any{"kprobes": []any{
			map[string]any{"call": "fd_install", "tags": []any{"observability", "nmt:0f3c"}},
		}},
	}}
	mustDeny(t, admin.Create(ctx, tp), PolicyChildrenGuard, msg)
	tp.Object["spec"].(map[string]any)["kprobes"].([]any)[0].(map[string]any)["tags"] = []any{"observability"}
	mustAllow(t, admin.Create(ctx, tp))

	mustAllow(t, admin.Create(ctx, cnpObject(nsShop, "nmtx-is-fine", nil)))
}

func TestChildrenGuardSystemDeleters(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	gc := as(t, saGC)
	owner := ownerMP(t, nsShop, "owner-g")
	for _, n := range []string{"owner-g", "owner-g-nmt-cabcdef", "owner-g-del"} {
		mustAllow(t, op.Create(ctx, childOf(owner, n)))
	}

	// GC orphaning is a PATCH that removes the ownerReference, even on reserved names.
	orphan := client.RawPatch(types.MergePatchType, []byte(`{"metadata":{"ownerReferences":null}}`))
	mustAllow(t, gc.Patch(ctx, childOf(owner, "owner-g-nmt-cabcdef"), orphan))
	mustAllow(t, gc.Patch(ctx, childOf(owner, "owner-g"), orphan))
	// The orphaned child is released: its users may change or delete it.
	released := childOf(owner, "owner-g")
	get(t, released)
	released.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{}}
	mustAllow(t, as(t, userAlice).Update(ctx, released))
	mustAllow(t, as(t, userAlice).Delete(ctx, childOf(owner, "owner-g")))

	// GC may delete, but not edit the spec.
	mustAllow(t, op.Create(ctx, childOf(owner, "owner-g-spec")))
	specPatch := client.RawPatch(types.MergePatchType, []byte(`{"spec":{"ingress":[]}}`))
	mustDeny(t, gc.Patch(ctx, childOf(owner, "owner-g-spec"), specPatch), PolicyChildrenGuard, "change its ManagedPolicy")
	mustAllow(t, gc.Delete(ctx, childOf(owner, "owner-g-del")))
	mustAllow(t, op.Create(ctx, childOf(owner, "owner-g-nmt-cdead00")))
	mustAllow(t, gc.Delete(ctx, childOf(owner, "owner-g-nmt-cdead00")))

	// Namespace teardown: DeleteCollection items reach admission with request.name "".
	tdOwner := ownerMP(t, nsTeardown, "td-owner")
	mustAllow(t, op.Create(ctx, childOf(tdOwner, "td-owner")))
	mustDeny(t, admin.DeleteAllOf(ctx, cnpObject(nsTeardown, "", nil), client.InNamespace(nsTeardown)),
		PolicyChildrenGuard, "delete its ManagedPolicy")
	mustAllow(t, as(t, saNSCtl).DeleteAllOf(ctx, cnpObject(nsTeardown, "", nil), client.InNamespace(nsTeardown)))
}

func TestChildrenGuardBreakGlassDryRunAndStatus(t *testing.T) {
	ctx := context.Background()
	op := as(t, v1alpha1.OperatorUsername)
	owner := ownerMP(t, nsShop, "owner-b")
	mustAllow(t, op.Create(ctx, childOf(owner, "owner-b")))

	live := childOf(owner, "owner-b")
	get(t, live)
	live.Object["spec"] = map[string]any{"endpointSelector": map[string]any{}, "ingress": []any{}}
	mustAllow(t, as(t, userBree, groupBreak).Update(ctx, live))

	// A dry run persists nothing; `nomo plan` dry-runs rendered children.
	fake := childOf(owner, "owner-b-nmt-c000000")
	mustAllow(t, as(t, userAlice).Create(ctx, fake.DeepCopy(), client.DryRunAll))
	mustDeny(t, as(t, userAlice).Create(ctx, fake), PolicyChildrenGuard, "managed-by=nomothetes")

	// Status writes (Cilium's Valid condition) are a subresource, which the guard does not match.
	get(t, live)
	live.Object["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Valid", "status": "True"}}}
	mustAllow(t, as(t, saCiliumOp).Status().Update(ctx, live))
}
