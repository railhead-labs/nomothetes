package controller

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	discoveryfake "k8s.io/client-go/discovery/fake"
	clienttesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// fakeKinds returns discovery that serves CNP only, and a client whose
// access reviews deny the verbs in denied and count the calls.
func fakeKinds(t *testing.T, denied ...string) (*discoveryfake.FakeDiscovery, client.Client, *int) {
	t.Helper()
	disc := &discoveryfake.FakeDiscovery{Fake: &clienttesting.Fake{Resources: []*metav1.APIResourceList{{
		GroupVersion: "cilium.io/v2",
		APIResources: []metav1.APIResource{{Name: "ciliumnetworkpolicies", Kind: "CiliumNetworkPolicy", Namespaced: true}},
	}}}}
	calls := 0
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			r := obj.(*authorizationv1.SelfSubjectAccessReview)
			calls++
			r.Status.Allowed = true
			for _, d := range denied {
				if r.Spec.ResourceAttributes.Verb == d {
					r.Status.Allowed = false
				}
			}
			return nil
		},
	}).Build()
	return disc, c, &calls
}

func TestKindCheckerServedAndAllowed(t *testing.T) {
	disc, c, _ := fakeKinds(t)
	reason, msg, err := NewKindChecker(disc, c, opconfig.Default(), 0).Check(context.Background(), kinds.CiliumNetworkPolicy, "shop")
	if err != nil || reason != "" {
		t.Fatalf("Check = %q %q %v", reason, msg, err)
	}
}

func TestKindCheckerNotServed(t *testing.T) {
	disc, c, _ := fakeKinds(t)
	cfg := opconfig.Default()
	cfg.Kinds.CiliumClusterwide = true
	reason, msg, err := NewKindChecker(disc, c, cfg, 0).Check(context.Background(), kinds.CiliumClusterwideNetworkPolicy, "")
	if err != nil || reason != v1alpha1.ReasonKindNotServed || !strings.Contains(msg, "CiliumClusterwideNetworkPolicy") {
		t.Fatalf("Check = %q %q %v", reason, msg, err)
	}
	tp, ok := kinds.ByKind("TracingPolicy")
	if !ok {
		t.Fatal("kinds.ByKind does not know TracingPolicy")
	}
	if reason, _, _ := NewKindChecker(disc, c, cfg, 0).Check(context.Background(), tp, ""); reason != v1alpha1.ReasonKindNotServed {
		t.Fatalf("a kind this release does not serve = %q", reason)
	}
}

func TestKindCheckerFamilyDisabled(t *testing.T) {
	disc, c, calls := fakeKinds(t)
	reason, msg, _ := NewKindChecker(disc, c, opconfig.Default(), 0).Check(context.Background(), kinds.CiliumClusterwideNetworkPolicy, "")
	if reason != v1alpha1.ReasonKindNotPermitted || !strings.Contains(msg, "kinds.ciliumClusterwide") {
		t.Fatalf("Check = %q %q", reason, msg)
	}
	if *calls != 0 {
		t.Fatal("a disabled family needs no access review")
	}
}

// Each access review must ask about the exact resource and scope the operator
// writes: Namespace, Group, Version, Resource and Verb, with Namespace ""
// for a cluster-scoped kind.
func TestKindCheckerReviewAttributes(t *testing.T) {
	disc := &discoveryfake.FakeDiscovery{Fake: &clienttesting.Fake{Resources: []*metav1.APIResourceList{{
		GroupVersion: "cilium.io/v2",
		APIResources: []metav1.APIResource{
			{Name: "ciliumnetworkpolicies", Kind: "CiliumNetworkPolicy", Namespaced: true},
			{Name: "ciliumclusterwidenetworkpolicies", Kind: "CiliumClusterwideNetworkPolicy"},
		},
	}}}}
	var got []authorizationv1.ResourceAttributes
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
		Create: func(_ context.Context, _ client.WithWatch, obj client.Object, _ ...client.CreateOption) error {
			r := obj.(*authorizationv1.SelfSubjectAccessReview)
			got = append(got, *r.Spec.ResourceAttributes)
			r.Status.Allowed = true
			return nil
		},
	}).Build()
	cfg := opconfig.Default()
	cfg.Kinds.CiliumClusterwide = true
	for _, tc := range []struct {
		kind      kinds.Kind
		namespace string
		resource  string
	}{
		{kinds.CiliumNetworkPolicy, "shop", "ciliumnetworkpolicies"},
		{kinds.CiliumClusterwideNetworkPolicy, "", "ciliumclusterwidenetworkpolicies"},
	} {
		got = nil
		if reason, msg, err := NewKindChecker(disc, c, cfg, 0).Check(context.Background(), tc.kind, tc.namespace); reason != "" || err != nil {
			t.Fatalf("%s: Check = %q %q %v", tc.kind.Kind, reason, msg, err)
		}
		var want []authorizationv1.ResourceAttributes
		for _, verb := range childVerbs {
			want = append(want, authorizationv1.ResourceAttributes{
				Namespace: tc.namespace, Verb: verb, Group: "cilium.io", Version: "v2", Resource: tc.resource,
			})
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: access reviews = %+v, want %+v", tc.kind.Kind, got, want)
		}
	}
}

func TestKindCheckerDeniedVerb(t *testing.T) {
	disc, c, _ := fakeKinds(t, "delete")
	reason, msg, _ := NewKindChecker(disc, c, opconfig.Default(), 0).Check(context.Background(), kinds.CiliumNetworkPolicy, "shop")
	if reason != v1alpha1.ReasonKindNotPermitted || !strings.Contains(msg, "delete") || !strings.Contains(msg, "in namespace shop") {
		t.Fatalf("Check = %q %q", reason, msg)
	}
}

func TestKindCheckerCachesAnswers(t *testing.T) {
	disc, c, calls := fakeKinds(t)
	k := NewKindChecker(disc, c, opconfig.Default(), time.Minute)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	k.now = func() time.Time { return now }
	for range 3 {
		if reason, _, err := k.Check(context.Background(), kinds.CiliumNetworkPolicy, "shop"); reason != "" || err != nil {
			t.Fatalf("Check = %q %v", reason, err)
		}
	}
	if *calls != len(childVerbs) {
		t.Fatalf("access reviews = %d, want %d (one round, then cached)", *calls, len(childVerbs))
	}
	now = now.Add(2 * time.Minute)
	if _, _, err := k.Check(context.Background(), kinds.CiliumNetworkPolicy, "shop"); err != nil {
		t.Fatal(err)
	}
	if *calls != 2*len(childVerbs) {
		t.Fatalf("access reviews after the ttl = %d", *calls)
	}
}

// Access reviews are cached per namespace, and namespaces come and go: an
// expired entry is dropped, not kept for the life of the process. Without a
// ttl nothing is kept at all.
func TestKindCheckerDropsExpiredEntries(t *testing.T) {
	ctx := context.Background()
	disc, c, _ := fakeKinds(t)
	k := NewKindChecker(disc, c, opconfig.Default(), time.Minute)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	k.now = func() time.Time { return now }
	keys := func() []string {
		k.mu.Lock()
		defer k.mu.Unlock()
		out := make([]string, 0, len(k.cache))
		for key := range k.cache {
			out = append(out, key)
		}
		slices.Sort(out)
		return out
	}
	for _, ns := range []string{"gone-1", "gone-2"} {
		if reason, _, err := k.Check(ctx, kinds.CiliumNetworkPolicy, ns); reason != "" || err != nil {
			t.Fatalf("Check(%s) = %q %v", ns, reason, err)
		}
	}
	if got := keys(); len(got) != 3 {
		t.Fatalf("cache = %v, want served plus two namespaces", got)
	}
	now = now.Add(2 * time.Minute)
	if reason, _, err := k.Check(ctx, kinds.CiliumNetworkPolicy, "shop"); reason != "" || err != nil {
		t.Fatalf("Check(shop) = %q %v", reason, err)
	}
	want := []string{"allowed|cilium.io/v2|CiliumNetworkPolicy|shop", "served|cilium.io/v2|CiliumNetworkPolicy"}
	if got := keys(); !slices.Equal(got, want) {
		t.Fatalf("cache after the ttl = %v, want %v", got, want)
	}

	for _, ttl := range []time.Duration{0, -1} {
		k := NewKindChecker(disc, c, opconfig.Default(), ttl)
		if _, _, err := k.Check(ctx, kinds.CiliumNetworkPolicy, "shop"); err != nil {
			t.Fatal(err)
		}
		if len(k.cache) != 0 {
			t.Fatalf("ttl %v: cache = %v, want nothing kept", ttl, k.cache)
		}
	}
}
