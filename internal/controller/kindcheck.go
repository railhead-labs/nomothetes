package controller

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// childVerbs are the verbs the operator needs on every child kind.
var childVerbs = []string{"get", "create", "update", "delete"}

// KindChecker decides KindNotServed and KindNotPermitted (design §3 step 3).
// It asks discovery whether the cluster serves a kind and asks
// SelfSubjectAccessReview whether the operator may write it, and caches
// both answers for ttl.
type KindChecker struct {
	disc discovery.DiscoveryInterface
	c    client.Client
	cfg  *opconfig.Config
	ttl  time.Duration
	now  func() time.Time

	mu    sync.Mutex
	cache map[string]kindEntry
}

type kindEntry struct {
	ok  bool
	at  time.Time
	msg string
}

// NewKindChecker returns a KindChecker. c creates the access reviews as the
// operator's own identity. A ttl of 0 asks every time.
func NewKindChecker(disc discovery.DiscoveryInterface, c client.Client, cfg *opconfig.Config, ttl time.Duration) *KindChecker {
	return &KindChecker{disc: disc, c: c, cfg: cfg, ttl: ttl, now: time.Now, cache: map[string]kindEntry{}}
}

// Check returns "" when the operator may write kind in namespace ("" for
// cluster scope), or the Applied reason (ReasonKindNotServed or
// ReasonKindNotPermitted) and a fixed message. err is set only when the API
// server could not answer.
func (k *KindChecker) Check(ctx context.Context, kind kinds.Kind, namespace string) (reason, message string, err error) {
	if !kind.Served {
		return v1alpha1.ReasonKindNotServed, fmt.Sprintf("%s is not served until milestone %s", kind.Kind, kind.Milestone), nil
	}
	if !k.cfg.Kinds.Enabled(kind.Family) {
		return v1alpha1.ReasonKindNotPermitted, fmt.Sprintf("kind family %s is not enabled (chart value kinds.%s)", kind.Family, kind.Family), nil
	}
	served, msg, err := k.cached("served|"+kind.APIVersion()+"|"+kind.Kind, func() (bool, string, error) {
		return k.served(kind)
	})
	if err != nil {
		return "", "", err
	}
	if !served {
		return v1alpha1.ReasonKindNotServed, msg, nil
	}
	allowed, msg, err := k.cached("allowed|"+kind.APIVersion()+"|"+kind.Kind+"|"+namespace, func() (bool, string, error) {
		return k.allowed(ctx, kind, namespace)
	})
	if err != nil {
		return "", "", err
	}
	if !allowed {
		return v1alpha1.ReasonKindNotPermitted, msg, nil
	}
	return "", "", nil
}

func (k *KindChecker) cached(key string, fn func() (bool, string, error)) (bool, string, error) {
	k.mu.Lock()
	e, ok := k.cache[key]
	k.mu.Unlock()
	now := k.now()
	if ok && k.ttl > 0 && now.Sub(e.at) < k.ttl {
		return e.ok, e.msg, nil
	}
	v, msg, err := fn()
	if err != nil {
		return false, "", err
	}
	if k.ttl <= 0 {
		return v, msg, nil // never read back, so not kept
	}
	k.mu.Lock()
	// Access reviews are keyed by namespace: drop expired entries, so those
	// of namespaces that are gone do not pile up.
	for old, e := range k.cache {
		if now.Sub(e.at) >= k.ttl {
			delete(k.cache, old)
		}
	}
	k.cache[key] = kindEntry{ok: v, at: now, msg: msg}
	k.mu.Unlock()
	return v, msg, nil
}

func (k *KindChecker) served(kind kinds.Kind) (bool, string, error) {
	notServed := fmt.Sprintf("the cluster does not serve %s %s", kind.APIVersion(), kind.Kind)
	list, err := k.disc.ServerResourcesForGroupVersion(kind.APIVersion())
	if apierrors.IsNotFound(err) {
		return false, notServed, nil
	}
	if err != nil {
		return false, "", fmt.Errorf("discovery %s: %w", kind.APIVersion(), err)
	}
	for _, r := range list.APIResources {
		if r.Name == kind.Resource && r.Kind == kind.Kind {
			return true, "", nil
		}
	}
	return false, notServed, nil
}

func (k *KindChecker) allowed(ctx context.Context, kind kinds.Kind, namespace string) (bool, string, error) {
	var denied []string
	for _, verb := range childVerbs {
		r := &authorizationv1.SelfSubjectAccessReview{Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace, Verb: verb, Group: kind.Group, Version: kind.Version, Resource: kind.Resource,
			},
		}}
		if err := k.c.Create(ctx, r); err != nil {
			return false, "", fmt.Errorf("selfsubjectaccessreview %s %s: %w", verb, kind.Resource, err)
		}
		if !r.Status.Allowed {
			denied = append(denied, verb)
		}
	}
	if len(denied) > 0 {
		scope := "cluster-wide"
		if namespace != "" {
			scope = "in namespace " + namespace
		}
		return false, fmt.Sprintf("the operator may not %s %s %s", strings.Join(denied, ", "), kind.Resource, scope), nil
	}
	return true, "", nil
}
