package controller

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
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
	// ValidatorDisabled is true when cilium-operator runs with its policy
	// validator off, so it does not write Valid: its Deployment sets
	// --validate-network-policy to false; or sets no flag and sets the
	// environment variable CILIUM_VALIDATE_NETWORK_POLICY to false; or sets
	// neither and cilium-config sets validate-network-policy to false. A
	// value cilium-operator cannot parse, or an environment value from
	// valueFrom (not read here), never counts as off.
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
	// cachedRead says whether cached.Cilium.Config was read from a
	// cilium-config that exists (InfoFacts).
	cachedRead bool
	// config is the last cilium-config read (zero when none was, or it did
	// not exist), configValidator its validate-network-policy setting, and
	// configFailingSince is when reads of it began to fail (zero after a
	// successful read). All three outlive the ttl cache.
	config             nomoinfo.CiliumConfig
	configValidator    validatorSetting
	configFailingSince time.Time
	// configRead is true when config was read from a cilium-config that
	// exists: false before the first successful read and after a read that
	// found none. It outlives the ttl cache too.
	configRead bool
}

// NewCiliumFacts returns a CiliumFacts for the Cilium namespace. A ttl of 0
// reads on every call.
func NewCiliumFacts(r client.Reader, namespace string, ttl time.Duration) *CiliumFacts {
	return &CiliumFacts{reader: r, namespace: namespace, ttl: ttl, now: time.Now}
}

// Facts implements FactsSource.
func (c *CiliumFacts) Facts(ctx context.Context) (Facts, error) {
	f, _, err := c.facts(ctx)
	return f, err
}

// facts is Facts, and also says whether f.Cilium.Config was read from a
// cilium-config that exists (InfoFacts).
func (c *CiliumFacts) facts(ctx context.Context) (Facts, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.ttl > 0 && !c.at.IsZero() && now.Sub(c.at) < c.ttl {
		return c.cached, c.cachedRead, c.err
	}
	f, read, err := c.read(ctx, now)
	if err != nil && ctx.Err() != nil {
		// The caller's context ended (cancelled, or its deadline passed):
		// the error says nothing about the cluster, so it is not cached for
		// the next caller (and readConfig did not count it toward
		// ciliumConfigGrace).
		return f, read, err
	}
	c.cached, c.cachedRead, c.err, c.at = f, read, err, now
	return f, read, err
}

func (c *CiliumFacts) read(ctx context.Context, now time.Time) (Facts, bool, error) {
	f := Facts{Cilium: nomoinfo.Cilium{Version: "unknown", Namespace: c.namespace}}
	var errs []error
	get := func(name string, obj client.Object) bool {
		err := c.reader.Get(ctx, types.NamespacedName{Namespace: c.namespace, Name: name}, obj)
		if err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
		return err == nil
	}

	cfg, cfgValidator, cfgRead, err := c.readConfig(ctx, now)
	if err != nil {
		errs = append(errs, err)
	}
	f.Cilium.Config = cfg

	ds := &appsv1.DaemonSet{}
	if get(CiliumAgentDaemonSet, ds) {
		f.Cilium.Version = agentVersion(ds.Spec.Template.Spec.Containers)
	}

	dep := &appsv1.Deployment{}
	flagValidator, envValidator := validatorUnset, validatorUnset
	if get(CiliumOperatorDeployment, dep) {
		cs := dep.Spec.Template.Spec.Containers
		flagValidator, envValidator = validatorFlag(cs), validatorEnv(cs)
	}
	f.ValidatorDisabled = validatorDisabled(flagValidator, envValidator, cfgValidator)

	lease := &coordinationv1.Lease{}
	if get(CiliumOperatorLease, lease) {
		f.Cilium.OperatorLeaseHeld = leaseHeld(lease, now)
	}
	return f, cfgRead, errors.Join(errs...)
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
// The second result is the validate-network-policy setting of the value
// returned. The third says whether that value was read from a cilium-config
// that exists: false for NotFound, for an unreadable cilium-config, and for
// a failure while no last value read is kept.
func (c *CiliumFacts) readConfig(ctx context.Context, now time.Time) (nomoinfo.CiliumConfig, validatorSetting, bool, error) {
	cm := &corev1.ConfigMap{}
	err := c.reader.Get(ctx, types.NamespacedName{Namespace: c.namespace, Name: CiliumConfigName}, cm)
	switch {
	case err == nil:
		c.config, c.configValidator, c.configRead = configFrom(cm.Data), validatorConfig(cm.Data), true
	case apierrors.IsNotFound(err):
		c.config, c.configValidator, c.configRead = nomoinfo.CiliumConfig{}, validatorUnset, false
	case ctx.Err() != nil:
		// The caller's context ended, which says nothing about cilium-config:
		// keep the last value and leave the failure clock alone. A timeout
		// of the client itself, while the caller's context is live, is a
		// transient failure (below).
		return c.config, c.configValidator, c.configRead, fmt.Errorf("reading %s: %w", CiliumConfigName, err)
	default:
		if c.configFailingSince.IsZero() {
			c.configFailingSince = now
		}
		failing := now.Sub(c.configFailingSince)
		if apierrors.IsForbidden(err) {
			return nomoinfo.CiliumConfig{}, validatorUnset, false, fmt.Errorf("%w: %w", errCiliumConfigUnreadable, err)
		}
		if failing > ciliumConfigGrace {
			return nomoinfo.CiliumConfig{}, validatorUnset, false, fmt.Errorf("%w: reads have failed for %s: %w", errCiliumConfigUnreadable, failing.Round(time.Second), err)
		}
		return c.config, c.configValidator, c.configRead, fmt.Errorf("reading %s (failing for %s; the last value read is kept until reads have failed for more than %s): %w",
			CiliumConfigName, failing.Round(time.Second), ciliumConfigGrace, err)
	}
	c.configFailingSince = time.Time{}
	return c.config, c.configValidator, c.configRead, nil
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

// validatorSetting is what one source sets cilium-operator's
// validate-network-policy to.
type validatorSetting int

const (
	// validatorUnset: the source does not set it; the next one decides.
	validatorUnset validatorSetting = iota
	validatorOn
	validatorOff
	// validatorUnknown: a value cilium-operator cannot parse. It then
	// refuses to start (cobra returns pflag's parse error, validateConfigMap
	// rejects a cilium-config value, and hive fails to decode an environment
	// value), so it is never off. An environment value from valueFrom, which
	// CiliumFacts does not resolve, is unknown too.
	validatorUnknown
)

func settingOf(v bool) validatorSetting {
	if v {
		return validatorOn
	}
	return validatorOff
}

// validatorDisabled reports whether cilium-operator runs with its policy
// validator off. In Cilium 1.18 to 1.20 the flag is a hive cell config
// (default true) bound to one viper instance, together with the environment
// variable CILIUM_VALIDATE_NETWORK_POLICY and the cilium-config keys
// cilium-operator reads from its --config-dir. Viper takes a flag set on the
// command line first, then the environment, then the config directory, then
// the default. An unparseable flag or cilium-config value stops
// cilium-operator from starting whatever the other sources say: not off. An
// environment value is read only when no flag is set, so an unknown one
// (unparseable, or from valueFrom) is not off there, and a flag still decides
// over it.
func validatorDisabled(flag, env, config validatorSetting) bool {
	switch {
	case flag == validatorUnknown || config == validatorUnknown:
		return false
	case flag != validatorUnset:
		return flag == validatorOff
	case env != validatorUnset:
		return env == validatorOff
	default:
		return config == validatorOff
	}
}

// validatorConfig reads validate-network-policy from cilium-config data.
// cilium-operator reads each key of its config directory trimmed and checks a
// bool with cast.ToBoolE, which is strconv.ParseBool: nomoinfo.ParseBool. A
// key that is present but empty does not parse either.
func validatorConfig(data map[string]string) validatorSetting {
	raw, ok := data["validate-network-policy"]
	if !ok {
		return validatorUnset
	}
	v, known := nomoinfo.ParseBool(raw)
	if !known {
		return validatorUnknown
	}
	return settingOf(v)
}

// validatorFlagName is the cilium-operator flag that switches the validator.
const validatorFlagName = "--validate-network-policy"

// validatorFlag reads --validate-network-policy from the cilium-operator
// container (the container of that name, as in the Cilium chart, or else the
// first one) as pflag v1.0.10 parses a bool flag for cilium-operator:
//   - the bare flag is true (NoOptDefVal "true"); a separate "false" after it
//     is a positional argument, not its value;
//   - "=<v>" sets strconv.ParseBool(v), untrimmed;
//   - the last occurrence wins, and "--" ends the flags;
//   - a value ParseBool rejects stops the parse, and cilium-operator does not
//     start (validatorUnknown).
//
// Other flags are not modelled, so a flag that takes the next argument as its
// value is not either.
func validatorFlag(cs []corev1.Container) validatorSetting {
	c := operatorContainer(cs)
	if c == nil {
		return validatorUnset
	}
	// pflag parses argv[1:]. With Command set, argv[0] is Command[0];
	// without, it is the image's entrypoint and Args follow it.
	args := c.Args
	if len(c.Command) > 0 {
		args = append(append([]string(nil), c.Command[1:]...), c.Args...)
	}
	s := validatorUnset
	for _, a := range args {
		if a == "--" {
			break
		}
		rest, ok := strings.CutPrefix(a, validatorFlagName)
		switch {
		case !ok:
		case rest == "":
			s = validatorOn
		case rest[0] == '=':
			v, err := strconv.ParseBool(rest[1:])
			if err != nil {
				return validatorUnknown
			}
			s = settingOf(v)
		}
	}
	return s
}

// validatorEnvName is the environment variable cilium-operator reads
// validate-network-policy from. In Cilium 1.18 to 1.20 hive binds every cell
// flag to viper with BindEnv(flag, EnvPrefix + upper(flag with "-" as "_")),
// and Cilium's EnvPrefix is "CILIUM_". Viper looks the name up as given:
// environment variable names are case-sensitive.
const validatorEnvName = "CILIUM_VALIDATE_NETWORK_POLICY"

// validatorEnv reads CILIUM_VALIDATE_NETWORK_POLICY from the env of the
// cilium-operator container (operatorContainer, as for the flag):
//   - a name listed more than once takes its last entry, as the kubelet
//     builds the environment in order and a later entry replaces an earlier
//     one;
//   - a literal value is decoded as hive does: mapstructure's weak
//     string-to-bool, strconv.ParseBool untrimmed. A value ParseBool rejects
//     fails hive's config decode, and cilium-operator does not start
//     (validatorUnknown). A literal that ParseBool accepts holds no "$(",
//     so the kubelet's $(VAR) expansion cannot change it; one that holds a
//     reference is unknown here, never off;
//   - an empty value is unset: viper ignores an empty variable (AllowEmptyEnv
//     is false, and neither hive nor Cilium sets it), so cilium-config or
//     the default decides;
//   - valueFrom (configMapKeyRef, secretKeyRef, fieldRef, ...) is unknown:
//     its value lives elsewhere and is not read, so it is never off.
//
// envFrom is not modelled: the referenced objects are not read, and the
// Cilium chart (1.18.17 to 1.20.5) puts no envFrom on the cilium-operator
// container. A variable set only through envFrom reads as unset.
func validatorEnv(cs []corev1.Container) validatorSetting {
	c := operatorContainer(cs)
	if c == nil {
		return validatorUnset
	}
	var last *corev1.EnvVar
	for i := range c.Env {
		if c.Env[i].Name == validatorEnvName {
			last = &c.Env[i]
		}
	}
	switch {
	case last == nil:
		return validatorUnset
	case last.Value != "":
		// The kubelet uses Value when it is not empty, before valueFrom.
		v, err := strconv.ParseBool(last.Value)
		if err != nil {
			return validatorUnknown
		}
		return settingOf(v)
	case last.ValueFrom != nil:
		return validatorUnknown
	default:
		return validatorUnset
	}
}

// operatorContainer returns the container named cilium-operator, or the
// first container when none has that name.
func operatorContainer(cs []corev1.Container) *corev1.Container {
	for i := range cs {
		if cs[i].Name == "cilium-operator" {
			return &cs[i]
		}
	}
	if len(cs) > 0 {
		return &cs[0]
	}
	return nil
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
