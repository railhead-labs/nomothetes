package nomoinfo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/nomothetes/nomothetes/internal/canon"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// PublishInterval is the publication period: at most once a minute (design §5).
const PublishInterval = time.Minute

// GuardFunc reports the admission guard. cmd/operator adapts admission.Guard
// to it (nomoinfo cannot import admission, which imports nomoinfo).
type GuardFunc func(ctx context.Context) (Guard, error)

// CiliumFunc reports the cluster's Cilium facts. cmd/operator adapts M0.03's
// controller.CiliumFacts to it, so nomothetes-info shows exactly the facts
// the reconciler acts on (nomoinfo cannot import controller, which imports
// nomoinfo). On an error it still returns usable, conservative facts. The
// error wraps ErrCiliumConfigNotRead when Config holds no value read from a
// cilium-config the operator found; QueryAPIExposure is then Unknown.
type CiliumFunc func(ctx context.Context) (Cilium, error)

// PublisherOptions are the publisher's dependencies.
type PublisherOptions struct {
	// Client writes nomothetes-info.
	Client client.Client
	// Reader reads single named objects without a cache (mgr.GetAPIReader()).
	// RBAC grants get by name only, so a cached reader would fail to list.
	Reader client.Reader
	// Mapper finds served kinds (network-policy-api).
	Mapper meta.RESTMapper
	Config *opconfig.Config
	Guard  GuardFunc
	// Cilium reports the Cilium facts. Nil means version "unknown" and
	// nothing else known, so QueryAPIExposure is Unknown.
	Cilium CiliumFunc
	// OperatorVersion is version.Get().Version.
	OperatorVersion string
	// ExpectedNetworkPolicyPath is the mounted nomothetes-config key
	// OperatorNetworkPolicyKey. A missing file means networkPolicy.enabled=false.
	ExpectedNetworkPolicyPath string
	// Now defaults to time.Now.
	Now func() time.Time
	// Log defaults to a logger that discards.
	Log logr.Logger
}

// Publisher writes nomothetes-info. It runs on the leader only.
type Publisher struct{ o PublisherOptions }

// NewPublisher returns a Publisher. Add it to the manager with mgr.Add.
func NewPublisher(o PublisherOptions) *Publisher {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log.GetSink() == nil {
		o.Log = logr.Discard()
	}
	return &Publisher{o: o}
}

// NeedLeaderElection makes the manager run the publisher on the leader only.
func (p *Publisher) NeedLeaderElection() bool { return true }

// Start publishes at once and then every PublishInterval until ctx ends.
// Failures are logged and retried on the next tick.
func (p *Publisher) Start(ctx context.Context) error {
	t := time.NewTicker(PublishInterval)
	defer t.Stop()
	for {
		if err := p.PublishOnce(ctx); err != nil {
			p.o.Log.Error(err, "publish nomothetes-info")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// PublishOnce collects Info and writes it into the existing nomothetes-info
// ConfigMap (the chart creates it; the operator may only get and update it).
func (p *Publisher) PublishOnce(ctx context.Context) error {
	info := p.Collect(ctx)
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{}
	if err := p.o.Reader.Get(ctx, client.ObjectKey{Namespace: p.o.Config.Namespace, Name: Name}, cm); err != nil {
		return fmt.Errorf("get %s: %w", Name, err)
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[DataKey] = string(b)
	if err := p.o.Client.Update(ctx, cm); err != nil {
		return fmt.Errorf("update %s: %w", Name, err)
	}
	return nil
}

// Collect gathers Info. A fact it cannot read becomes "unknown" or false and
// is logged; it never fails as a whole.
func (p *Publisher) Collect(ctx context.Context) *Info {
	cfg := p.o.Config
	families := []string{}
	for _, f := range cfg.Kinds.EnabledFamilies() {
		families = append(families, string(f))
	}
	info := &Info{
		Schema:              Schema,
		UpdatedAt:           p.o.Now().UTC().Truncate(time.Second),
		OperatorVersion:     p.o.OperatorVersion,
		ClusterUID:          p.clusterUID(ctx),
		Guard:               p.guard(ctx),
		ProtectedNamespaces: cfg.ProtectedSet(),
		Families:            families,
	}
	var configRead bool
	info.Cilium, configRead = p.cilium(ctx)
	info.Capabilities = Capabilities{
		NetworkPolicyAPIPresent: p.networkPolicyAPIPresent(),
		VisibilityTested:        VisibilityTested[CiliumMinor(info.Cilium.Version)],
	}
	// Without an enable-policy read from a cilium-config the operator found,
	// the operator cannot tell whether Cilium enforces the CNP at all.
	info.QueryAPIExposure = ExposureUnknown
	if configRead {
		info.QueryAPIExposure = p.exposure(ctx, info.Cilium.Config.EnablePolicy)
	}
	return info
}

func (p *Publisher) clusterUID(ctx context.Context) string {
	ns := &corev1.Namespace{}
	err := p.o.Reader.Get(ctx, client.ObjectKey{Name: "kube-system"}, ns)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			p.o.Log.Error(err, "read namespace kube-system")
		}
		return ""
	}
	return string(ns.UID)
}

func (p *Publisher) guard(ctx context.Context) Guard {
	if p.o.Guard == nil {
		return Guard{State: GuardMissing, Mismatches: []string{"guard: not configured"}}
	}
	g, err := p.o.Guard(ctx)
	if err != nil {
		p.o.Log.Error(err, "admission guard check")
		return Guard{State: GuardMissing, Mismatches: []string{"guard: check failed"}}
	}
	return g
}

// cilium returns the Cilium facts, and whether their Config was read from a
// cilium-config the operator found: false when Options.Cilium is nil or its
// error wraps ErrCiliumConfigNotRead.
func (p *Publisher) cilium(ctx context.Context) (Cilium, bool) {
	unknown := Cilium{Version: "unknown", Namespace: p.o.Config.Cilium.Namespace}
	if p.o.Cilium == nil {
		return unknown, false
	}
	c, err := p.o.Cilium(ctx)
	if err != nil {
		p.o.Log.Error(err, "read Cilium facts")
	}
	if c.Version == "" {
		c.Version = unknown.Version
	}
	if c.Namespace == "" {
		c.Namespace = unknown.Namespace
	}
	return c, !errors.Is(err, ErrCiliumConfigNotRead)
}

func (p *Publisher) networkPolicyAPIPresent() bool {
	if p.o.Mapper == nil {
		return false
	}
	for _, kind := range []string{"ClusterNetworkPolicy", "AdminNetworkPolicy", "BaselineAdminNetworkPolicy"} {
		ms, err := p.o.Mapper.RESTMappings(schema.GroupKind{Group: "policy.networking.k8s.io", Kind: kind})
		if err == nil && len(ms) > 0 {
			return true
		}
		if err != nil && !meta.IsNoMatchError(err) {
			p.o.Log.Error(err, "discover network-policy-api", "kind", kind)
		}
	}
	return false
}

var cnpGVK = schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: "CiliumNetworkPolicy"}

// exposure reports QueryAPIExposure (design §5). enablePolicy is the
// enable-policy of a cilium-config the operator read; Collect reports Unknown
// without calling exposure when it has none (no Options.Cilium, or
// ErrCiliumConfigNotRead). Cilium 1.18.17 trims and lowercases it
// (pkg/option/config.go: ReadDirConfig and c.EnablePolicy =
// strings.ToLower(...)) and knows "default", "always" and "never"
// (pkg/option/runtime_options.go); "default" is also the flag default when
// the key is absent (daemon/cmd/daemon_main.go). With "never" Cilium enforces
// no policy, so the port is Unrestricted whatever the CNP says. Any other
// value is Unknown whatever the CNP says: Cilium 1.18.17 does not refuse it at
// start-up, and the operator cannot tell how it is enforced. Only the three
// known values (or empty) go on to the CNP rules.
//
// Known limit, for M1: Restricted proves less than it says. Cilium unions the
// allow rules of every policy that selects the operator pod: other CNPs in
// the operator namespace, any CCNP, and a Kubernetes NetworkPolicy while
// enable-k8s-networkpolicy is on. Comparing the one named CNP therefore
// cannot prove that the query API port is restricted. enable-policy is also
// read from cilium-config only: a cilium-agent flag, CILIUM_ENABLE_POLICY, or
// a CiliumNodeConfig that overrides it on the nodes it selects is not seen.
// (In Cilium 1.18.17 the agent's config init container, cilium-dbg
// build-config, reads cilium-config and then the CiliumNodeConfigs in the
// Cilium namespace, and a later source's key replaces an earlier one's:
// cilium-dbg/cmd/build-config.go, pkg/option/resolver/resolver.go.)
func (p *Publisher) exposure(ctx context.Context, enablePolicy string) Exposure {
	switch strings.ToLower(strings.TrimSpace(enablePolicy)) {
	case "never":
		return ExposureUnrestricted
	case "", "default", "always":
	default:
		return ExposureUnknown
	}
	data, err := os.ReadFile(p.o.ExpectedNetworkPolicyPath)
	if errors.Is(err, os.ErrNotExist) || p.o.ExpectedNetworkPolicyPath == "" {
		return ExposureUnrestricted
	}
	if err != nil {
		p.o.Log.Error(err, "read expected operator network policy")
		return ExposureUnknown
	}
	var want map[string]any
	if err := yaml.Unmarshal(data, &want); err != nil {
		p.o.Log.Error(err, "parse expected operator network policy")
		return ExposureUnknown
	}
	live := &unstructured.Unstructured{}
	live.SetGroupVersionKind(cnpGVK)
	err = p.o.Reader.Get(ctx, client.ObjectKey{Namespace: p.o.Config.Namespace, Name: OperatorNetworkPolicyName}, live)
	switch {
	case apierrors.IsNotFound(err) || meta.IsNoMatchError(err):
		return ExposureUnrestricted
	case err != nil:
		p.o.Log.Error(err, "read operator network policy")
		return ExposureUnknown
	}
	// Cilium enforces spec and every entry of specs together. The chart's
	// copy holds spec only, so any specs list widens the policy.
	if _, found, _ := unstructured.NestedFieldNoCopy(live.Object, "specs"); found {
		return ExposureUnrestricted
	}
	liveSpec, _, _ := unstructured.NestedMap(live.Object, "spec")
	wantHash, err1 := canon.SHA256(want)
	liveHash, err2 := canon.SHA256(liveSpec)
	if err1 != nil || err2 != nil || wantHash != liveHash || !validTrue(live) {
		return ExposureUnrestricted
	}
	return ExposureRestricted
}

// validTrue reports whether Cilium's Valid condition is True.
func validTrue(u *unstructured.Unstructured) bool {
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conds {
		m, ok := c.(map[string]any)
		if ok && m["type"] == "Valid" && m["status"] == "True" {
			return true
		}
	}
	return false
}
