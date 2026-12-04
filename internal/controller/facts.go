package controller

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/nomothetes/nomothetes/internal/nomoinfo"
)

// Names of the Cilium objects the operator reads in the Cilium namespace.
const (
	CiliumConfigName         = "cilium-config"
	CiliumAgentDaemonSet     = "cilium"
	CiliumOperatorDeployment = "cilium-operator"
	// CiliumOperatorLease is held by the elected cilium-operator leader, the
	// only writer of the CNP and CCNP Valid condition.
	CiliumOperatorLease = "cilium-operator-resource-lock"
)

// Facts are the Cilium facts the reconcile loop depends on.
type Facts struct {
	// Cilium has the same shape as the nomothetes-info "cilium" object.
	Cilium nomoinfo.Cilium
	// ValidatorDisabled is true when cilium-operator does not write Valid:
	// its Deployment passes --validate-network-policy=false, or cilium-config
	// sets validate-network-policy to false.
	ValidatorDisabled bool
}

// CiliumMinor returns the Cilium minor, or 0 when the version is unknown.
func (f Facts) CiliumMinor() int { return nomoinfo.CiliumMinor(f.Cilium.Version) }

// FactsSource returns the current facts. On a read error they hold the
// conservative defaults (no shadow safety, no validator lease), or for
// cilium-config the last value read, and err says what failed; the
// reconciler retries rather than act on them. The one exception is
// errCiliumConfigUnreadable in err: candidates are then unsafe (design §16.3
// item 8), so the reconciler deletes them before it retries.
type FactsSource interface {
	Facts(ctx context.Context) (Facts, error)
}

// FactsFunc adapts a function to FactsSource. Tests use it.
type FactsFunc func(ctx context.Context) (Facts, error)

// Facts calls f.
func (f FactsFunc) Facts(ctx context.Context) (Facts, error) { return f(ctx) }

// errCiliumConfigUnreadable marks, in the error Facts returns, a cilium-config
// that cannot be read: the read was Forbidden, or reads have failed with
// anything but NotFound for more than ciliumConfigGrace. Design §16.3 item 8
// makes an unreadable enable-non-default-deny-policies as unsafe as false or
// missing.
var errCiliumConfigUnreadable = errors.New("cilium-config is unreadable")

// ciliumConfigGrace is how long reads of cilium-config may fail with an
// error other than NotFound or Forbidden (a timeout, a 5xx) before the
// setting counts as unreadable. It is the default probe timeout.
const ciliumConfigGrace = 2 * time.Minute

// CiliumFacts reads Facts from the Cilium namespace through an uncached
// reader and keeps the result for ttl.
type CiliumFacts struct {
	reader    client.Reader
	namespace string
	ttl       time.Duration
	now       func() time.Time

	mu     sync.Mutex
	cached Facts
	err    error
	at     time.Time
	// config is the last cilium-config read (zero when none was, or it did
	// not exist), and configFailingSince is when reads of it began to fail
	// (zero after a successful read). Both outlive the ttl cache.
	config             nomoinfo.CiliumConfig
	configFailingSince time.Time
}

// NewCiliumFacts returns a CiliumFacts for the Cilium namespace. A ttl of 0
// reads on every call.
func NewCiliumFacts(r client.Reader, namespace string, ttl time.Duration) *CiliumFacts {
	return &CiliumFacts{reader: r, namespace: namespace, ttl: ttl, now: time.Now}
}

// Facts implements FactsSource.
func (c *CiliumFacts) Facts(ctx context.Context) (Facts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.ttl > 0 && !c.at.IsZero() && now.Sub(c.at) < c.ttl {
		return c.cached, c.err
	}
	f, err := c.read(ctx, now)
	c.cached, c.err, c.at = f, err, now
	return f, err
}

func (c *CiliumFacts) read(ctx context.Context, now time.Time) (Facts, error) {
	f := Facts{Cilium: nomoinfo.Cilium{Version: "unknown", Namespace: c.namespace}}
	var errs []error
	get := func(name string, obj client.Object) bool {
		err := c.reader.Get(ctx, types.NamespacedName{Namespace: c.namespace, Name: name}, obj)
		if err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
		return err == nil
	}

	cfg, err := c.readConfig(ctx, now)
	if err != nil {
		errs = append(errs, err)
	}
	f.Cilium.Config = cfg
	if v, known := nomoinfo.ParseBool(cfg.ValidateNetworkPolicy); known && !v {
		f.ValidatorDisabled = true
	}

	ds := &appsv1.DaemonSet{}
	if get(CiliumAgentDaemonSet, ds) {
		f.Cilium.Version = agentVersion(ds.Spec.Template.Spec.Containers)
	}

	dep := &appsv1.Deployment{}
	if get(CiliumOperatorDeployment, dep) && validatorDisabledByArgs(dep.Spec.Template.Spec.Containers) {
		f.ValidatorDisabled = true
	}

	lease := &coordinationv1.Lease{}
	if get(CiliumOperatorLease, lease) {
		f.Cilium.OperatorLeaseHeld = leaseHeld(lease, now)
	}
	return f, errors.Join(errs...)
}

// readConfig reads cilium-config. ShadowSafe (M0.01-T19) is true only for an
// explicit true, so no cilium-config (NotFound), no key, false and a value
// ParseBool does not know all leave it false, and the pass deletes the
// candidates at once (design §16.3 item 8). A failed read is unreadable at
// once when it is Forbidden. Any other failure gets ciliumConfigGrace: until
// reads have failed without a break for longer, readConfig returns the last
// value read and an unmarked error, so the pass retries with back-off and
// keeps the candidates. A recreated candidate restarts candidateSince and
// every evidence window, and the Cilium agents pick up a cilium-config change
// only when they restart, so a short failure is no reason to delete one.
func (c *CiliumFacts) readConfig(ctx context.Context, now time.Time) (nomoinfo.CiliumConfig, error) {
	cm := &corev1.ConfigMap{}
	err := c.reader.Get(ctx, types.NamespacedName{Namespace: c.namespace, Name: CiliumConfigName}, cm)
	switch {
	case err == nil:
		c.config = configFrom(cm.Data)
	case apierrors.IsNotFound(err):
		c.config = nomoinfo.CiliumConfig{}
	default:
		if c.configFailingSince.IsZero() {
			c.configFailingSince = now
		}
		failing := now.Sub(c.configFailingSince)
		if apierrors.IsForbidden(err) {
			return nomoinfo.CiliumConfig{}, fmt.Errorf("%w: %w", errCiliumConfigUnreadable, err)
		}
		if failing > ciliumConfigGrace {
			return nomoinfo.CiliumConfig{}, fmt.Errorf("%w: reads have failed for %s: %w", errCiliumConfigUnreadable, failing.Round(time.Second), err)
		}
		return c.config, fmt.Errorf("reading %s (failing for %s; the last value read is kept until reads have failed for more than %s): %w",
			CiliumConfigName, failing.Round(time.Second), ciliumConfigGrace, err)
	}
	c.configFailingSince = time.Time{}
	return c.config, nil
}

// configFrom copies the cilium-config keys the operator reads.
func configFrom(d map[string]string) nomoinfo.CiliumConfig {
	return nomoinfo.CiliumConfig{
		EnableNonDefaultDenyPolicies:  d["enable-non-default-deny-policies"],
		EnablePolicy:                  d["enable-policy"],
		EnableK8sNetworkPolicy:        d["enable-k8s-networkpolicy"],
		EnableK8sClusterNetworkPolicy: d["enable-k8s-cluster-network-policy"],
		PolicyDefaultLocalCluster:     d["policy-default-local-cluster"],
		DisableEndpointCRD:            d["disable-endpoint-crd"],
		ClusterName:                   d["cluster-name"],
		Labels:                        d["labels"],
		ValidateNetworkPolicy:         d["validate-network-policy"],
	}
}

var semverRE = regexp.MustCompile(`^v?(\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?)$`)

// imageVersion returns the semver of an image reference's tag
// ("quay.io/cilium/cilium:v1.20.5@sha256:..." gives "1.20.5"), or "unknown".
func imageVersion(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	slash := strings.LastIndex(image, "/")
	colon := strings.LastIndex(image, ":")
	if colon <= slash {
		return "unknown"
	}
	m := semverRE.FindStringSubmatch(image[colon+1:])
	if m == nil {
		return "unknown"
	}
	return m[1]
}

// agentVersion reads the version of the cilium-agent container, or of the
// first container when none has that name.
func agentVersion(cs []corev1.Container) string {
	for _, c := range cs {
		if c.Name == "cilium-agent" {
			return imageVersion(c.Image)
		}
	}
	if len(cs) > 0 {
		return imageVersion(cs[0].Image)
	}
	return "unknown"
}

// validatorDisabledByArgs reports whether any container passes
// --validate-network-policy=false (or "--validate-network-policy false").
func validatorDisabledByArgs(cs []corev1.Container) bool {
	for _, c := range cs {
		args := append(append([]string(nil), c.Command...), c.Args...)
		for i, a := range args {
			switch {
			case a == "--validate-network-policy=false":
				return true
			case a == "--validate-network-policy" && i+1 < len(args) && args[i+1] == "false":
				return true
			}
		}
	}
	return false
}

// leaseHeld reports whether a Lease has a holder whose renewal has not expired.
func leaseHeld(l *coordinationv1.Lease, now time.Time) bool {
	s := l.Spec
	if s.HolderIdentity == nil || *s.HolderIdentity == "" || s.RenewTime == nil || s.LeaseDurationSeconds == nil {
		return false
	}
	expiry := s.RenewTime.Add(time.Duration(*s.LeaseDurationSeconds) * time.Second)
	return now.Before(expiry)
}
