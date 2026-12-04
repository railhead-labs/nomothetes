package controller

import (
	"context"
	"errors"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func TestImageVersion(t *testing.T) {
	for image, want := range map[string]string{
		"quay.io/cilium/cilium:v1.20.5@sha256:0123": "1.20.5",
		"quay.io/cilium/cilium:1.18.17":             "1.18.17",
		"localhost:5000/cilium:v1.19.0-rc.1":        "1.19.0-rc.1",
		"localhost:5000/cilium":                     "unknown",
		"quay.io/cilium/cilium:latest":              "unknown",
		"quay.io/cilium/cilium@sha256:0123":         "unknown",
		"":                                          "unknown",
	} {
		if got := imageVersion(image); got != want {
			t.Errorf("imageVersion(%q) = %q, want %q", image, got, want)
		}
	}
}

// cilium-operator parses --validate-network-policy with pflag v1.0.10 (the
// version Cilium 1.18.17, 1.19.11 and 1.20.5 require): a bool flag has
// NoOptDefVal "true", so the bare flag is true and a separate "false" after
// it is a positional argument, not its value; "=<v>" goes through
// strconv.ParseBool; the last occurrence wins; "--" ends the flags; and a
// value ParseBool rejects stops cilium-operator from starting (unknown).
func TestValidatorFlag(t *testing.T) {
	args := func(a ...string) []corev1.Container {
		return []corev1.Container{{Name: "cilium-operator", Command: []string{"cilium-operator-generic"}, Args: a}}
	}
	for _, tc := range []struct {
		name string
		cs   []corev1.Container
		want validatorSetting
	}{
		{"off", []corev1.Container{{Args: []string{"--config-dir=/tmp", "--validate-network-policy=false"}}}, validatorOff},
		// The plan read this as off. pflag sets the flag to true and leaves
		// "false" as a positional argument (cobra then refuses to start).
		{"offSplit", []corev1.Container{{Command: []string{"cilium-operator", "--validate-network-policy", "false"}}}, validatorOn},
		{"on", []corev1.Container{{Args: []string{"--validate-network-policy=true"}}}, validatorOn},
		{"no containers", nil, validatorUnset},
		{"not passed", args("--config-dir=/tmp/cilium/config-map", "--debug=false"), validatorUnset},
		{"=False", args("--validate-network-policy=False"), validatorOff},
		{"=0", args("--validate-network-policy=0"), validatorOff},
		{"=f", args("--validate-network-policy=f"), validatorOff},
		{"bare flag", args("--validate-network-policy"), validatorOn},
		{"last wins (off)", args("--validate-network-policy=true", "--validate-network-policy=false"), validatorOff},
		{"last wins (on)", args("--validate-network-policy=false", "--validate-network-policy"), validatorOn},
		{"in Command after the program", []corev1.Container{{Command: []string{"cilium-operator-generic", "--validate-network-policy=false"}}}, validatorOff},
		{"after --", args("--", "--validate-network-policy=false"), validatorUnset},
		{"unparseable", args("--validate-network-policy=maybe"), validatorUnknown},
		{"padded value", args("--validate-network-policy= false"), validatorUnknown},
		{"empty value", args("--validate-network-policy="), validatorUnknown},
		{"unparseable before a valid one", args("--validate-network-policy=maybe", "--validate-network-policy=false"), validatorUnknown},
		{"unparseable after a valid one", args("--validate-network-policy=false", "--validate-network-policy=no"), validatorUnknown},
		{"unexpanded variable", args("--validate-network-policy=$(VALIDATE)"), validatorUnknown},
		{"another flag", args("--validate-network-policy-interval=false"), validatorUnset},
		{"only the cilium-operator container counts", []corev1.Container{
			{Name: "sidecar", Args: []string{"--validate-network-policy=false"}},
			{Name: "cilium-operator", Args: []string{"--config-dir=/tmp"}},
		}, validatorUnset},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatorFlag(tc.cs); got != tc.want {
				t.Fatalf("validatorFlag = %d, want %d", got, tc.want)
			}
		})
	}
}

// ValidatorDisabled mirrors what cilium-operator runs with. Its flag and
// cilium-config (its --config-dir) feed one viper instance, where a flag set
// on the command line beats the config directory, which beats the default
// (true). A value cilium-operator cannot parse, in either place, stops it from
// starting, and never counts as off.
func TestCiliumFactsValidatorPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config map[string]string // nil: no cilium-config
		args   []string          // nil: no cilium-operator Deployment
		off    bool
	}{
		{"nothing", nil, nil, false},
		{"config false", map[string]string{"validate-network-policy": "false"}, nil, true},
		{"config False", map[string]string{"validate-network-policy": "False"}, nil, true},
		{"config 0, padded", map[string]string{"validate-network-policy": " 0\n"}, nil, true},
		{"config true", map[string]string{"validate-network-policy": "true"}, nil, false},
		{"flag false, no key", map[string]string{}, []string{"--validate-network-policy=false"}, true},
		{"flag false, no cilium-config", nil, []string{"--validate-network-policy=false"}, true},
		{"flag true beats config false", map[string]string{"validate-network-policy": "false"}, []string{"--validate-network-policy=true"}, false},
		{"bare flag beats config false", map[string]string{"validate-network-policy": "false"}, []string{"--validate-network-policy"}, false},
		{"flag false beats config true", map[string]string{"validate-network-policy": "true"}, []string{"--validate-network-policy=false"}, true},
		{"flag not passed, config false", map[string]string{"validate-network-policy": "false"}, []string{"--config-dir=/tmp/cilium/config-map"}, true},
		{"separate false is not the value", nil, []string{"--validate-network-policy", "false"}, false},
		{"unparseable flag, config false", map[string]string{"validate-network-policy": "false"}, []string{"--validate-network-policy=maybe"}, false},
		{"unparseable config, flag false", map[string]string{"validate-network-policy": "maybe"}, []string{"--validate-network-policy=false"}, false},
		{"empty config value, flag false", map[string]string{"validate-network-policy": ""}, []string{"--validate-network-policy=false"}, false},
		{"unparseable config alone", map[string]string{"validate-network-policy": "off"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(factsScheme(t))
			if tc.config != nil {
				b = b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
					Data:       tc.config,
				})
			}
			if tc.args != nil {
				b = b.WithObjects(&appsv1.Deployment{
					ObjectMeta: metav1.ObjectMeta{Name: CiliumOperatorDeployment, Namespace: "kube-system"},
					Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
						{Name: "cilium-operator", Command: []string{"cilium-operator-generic"}, Args: tc.args},
					}}}},
				})
			}
			f, err := NewCiliumFacts(b.Build(), "kube-system", 0).Facts(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if f.ValidatorDisabled != tc.off {
				t.Fatalf("ValidatorDisabled = %v, want %v", f.ValidatorDisabled, tc.off)
			}
		})
	}
}

// cilium-operator's hive binds validate-network-policy to the environment
// variable CILIUM_VALIDATE_NETWORK_POLICY (prefix CILIUM_, the flag name
// upper-cased, "-" to "_"). Viper ignores an empty variable (AllowEmptyEnv is
// false and nothing in Cilium or hive sets it), and hive decodes a set one
// with mapstructure's weak string-to-bool, strconv.ParseBool untrimmed; a
// value it rejects stops cilium-operator from starting (unknown). The kubelet
// sets a name listed twice from the last entry, and a valueFrom value lives
// elsewhere (unknown). Only the cilium-operator container counts.
func TestValidatorEnv(t *testing.T) {
	op := func(env ...corev1.EnvVar) []corev1.Container {
		return []corev1.Container{{Name: "cilium-operator", Env: env}}
	}
	lit := func(v string) corev1.EnvVar { return corev1.EnvVar{Name: validatorEnvName, Value: v} }
	from := func(src corev1.EnvVarSource) corev1.EnvVar {
		return corev1.EnvVar{Name: validatorEnvName, ValueFrom: &src}
	}
	cmRef := corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
		LocalObjectReference: corev1.LocalObjectReference{Name: "cilium-config"}, Key: "validate-network-policy",
	}}
	for _, tc := range []struct {
		name string
		cs   []corev1.Container
		want validatorSetting
	}{
		{"no containers", nil, validatorUnset},
		{"not set", op(corev1.EnvVar{Name: "CILIUM_DEBUG", Value: "false"}), validatorUnset},
		{"false", op(lit("false")), validatorOff},
		{"true", op(lit("true")), validatorOn},
		{"0", op(lit("0")), validatorOff},
		{"F", op(lit("F")), validatorOff},
		{"FALSE", op(lit("FALSE")), validatorOff},
		{"1", op(lit("1")), validatorOn},
		{"T", op(lit("T")), validatorOn},
		{"empty value is unset", op(lit("")), validatorUnset},
		{"padded value", op(lit(" false")), validatorUnknown},
		{"unparseable", op(lit("off")), validatorUnknown},
		{"unexpanded variable", op(lit("$(VALIDATE)")), validatorUnknown},
		{"configMapKeyRef", op(from(cmRef)), validatorUnknown},
		{"secretKeyRef", op(from(corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
			LocalObjectReference: corev1.LocalObjectReference{Name: "s"}, Key: "k",
		}})), validatorUnknown},
		{"fieldRef", op(from(corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"}})), validatorUnknown},
		{"last wins (on)", op(lit("false"), lit("true")), validatorOn},
		{"last wins (off)", op(lit("true"), lit("false")), validatorOff},
		{"last empty wins, unset", op(lit("false"), lit("")), validatorUnset},
		{"last valueFrom wins", op(lit("true"), from(cmRef)), validatorUnknown},
		{"literal after valueFrom", op(from(cmRef), lit("false")), validatorOff},
		{"name is case-sensitive", op(corev1.EnvVar{Name: "cilium_validate_network_policy", Value: "false"}), validatorUnset},
		{"envFrom is not modelled", []corev1.Container{{Name: "cilium-operator", EnvFrom: []corev1.EnvFromSource{{
			ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "env"}},
		}}}}, validatorUnset},
		{"only the cilium-operator container counts", []corev1.Container{
			{Name: "sidecar", Env: []corev1.EnvVar{lit("false")}},
			{Name: "cilium-operator"},
		}, validatorUnset},
		{"else the first container", []corev1.Container{
			{Name: "operator", Env: []corev1.EnvVar{lit("false")}},
			{Name: "sidecar"},
		}, validatorOff},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatorEnv(tc.cs); got != tc.want {
				t.Fatalf("validatorEnv = %d, want %d", got, tc.want)
			}
		})
	}
}

// CILIUM_VALIDATE_NETWORK_POLICY sits between the flag and cilium-config:
// viper takes a flag set on the command line, then the environment, then the
// config directory, then the default (true). An unparseable or valueFrom
// value is unknown, never off, unless a flag decides first (viper then never
// reads the variable). An unparseable cilium-config value stops
// cilium-operator whatever the environment says.
func TestCiliumFactsValidatorEnvPrecedence(t *testing.T) {
	envVar := func(v string) []corev1.EnvVar { return []corev1.EnvVar{{Name: validatorEnvName, Value: v}} }
	valueFrom := []corev1.EnvVar{{Name: validatorEnvName, ValueFrom: &corev1.EnvVarSource{
		ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "x"}, Key: "y"},
	}}}
	configFalse := map[string]string{"validate-network-policy": "false"}
	configTrue := map[string]string{"validate-network-policy": "true"}
	for _, tc := range []struct {
		name    string
		config  map[string]string // nil: no cilium-config
		args    []string
		env     []corev1.EnvVar
		sidecar []corev1.EnvVar // env of a sidecar listed before cilium-operator
		off     bool
	}{
		{"env true beats config false", configFalse, nil, envVar("true"), nil, false},
		{"env false beats config true", configTrue, nil, envVar("false"), nil, true},
		{"env false, no cilium-config", nil, nil, envVar("false"), nil, true},
		{"env 0 beats config true", configTrue, nil, envVar("0"), nil, true},
		{"flag true beats env false", nil, []string{"--validate-network-policy=true"}, envVar("false"), nil, false},
		{"bare flag beats env false", configFalse, []string{"--validate-network-policy"}, envVar("false"), nil, false},
		{"flag false beats env true", configTrue, []string{"--validate-network-policy=false"}, envVar("true"), nil, true},
		{"empty env, config false", configFalse, nil, envVar(""), nil, true},
		{"empty env, config true", configTrue, nil, envVar(""), nil, false},
		{"empty env alone", nil, nil, envVar(""), nil, false},
		{"unparseable env, config false", configFalse, nil, envVar("off"), nil, false},
		{"unparseable env alone", nil, nil, envVar("no"), nil, false},
		{"flag false beats unparseable env", nil, []string{"--validate-network-policy=false"}, envVar("off"), nil, true},
		{"valueFrom, config false", configFalse, nil, valueFrom, nil, false},
		{"valueFrom alone", nil, nil, valueFrom, nil, false},
		{"flag false beats valueFrom", nil, []string{"--validate-network-policy=false"}, valueFrom, nil, true},
		{"sidecar env false is ignored", configTrue, nil, nil, envVar("false"), false},
		{"sidecar env true is ignored", configFalse, nil, nil, envVar("true"), true},
		{"unparseable config, env false", map[string]string{"validate-network-policy": "maybe"}, nil, envVar("false"), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(factsScheme(t))
			if tc.config != nil {
				b = b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
					Data:       tc.config,
				})
			}
			cs := []corev1.Container{{Name: "cilium-operator", Command: []string{"cilium-operator-generic"}, Args: tc.args, Env: tc.env}}
			if tc.sidecar != nil {
				cs = append([]corev1.Container{{Name: "sidecar", Env: tc.sidecar}}, cs...)
			}
			b = b.WithObjects(&appsv1.Deployment{
				ObjectMeta: metav1.ObjectMeta{Name: CiliumOperatorDeployment, Namespace: "kube-system"},
				Spec:       appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: cs}}},
			})
			f, err := NewCiliumFacts(b.Build(), "kube-system", 0).Facts(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if f.ValidatorDisabled != tc.off {
				t.Fatalf("ValidatorDisabled = %v, want %v", f.ValidatorDisabled, tc.off)
			}
		})
	}
}

func TestLeaseHeld(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	lease := func(holder string, renewedAgo time.Duration, durationSec int32) *coordinationv1.Lease {
		return &coordinationv1.Lease{Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       ptr.To(holder),
			RenewTime:            &metav1.MicroTime{Time: now.Add(-renewedAgo)},
			LeaseDurationSeconds: ptr.To(durationSec),
		}}
	}
	if !leaseHeld(lease("op-1", 5*time.Second, 15), now) {
		t.Fatal("a fresh lease is held")
	}
	if leaseHeld(lease("op-1", 20*time.Second, 15), now) {
		t.Fatal("an expired lease is not held")
	}
	if leaseHeld(lease("", time.Second, 15), now) {
		t.Fatal("a lease without a holder is not held")
	}
	if leaseHeld(&coordinationv1.Lease{}, now) {
		t.Fatal("an empty lease is not held")
	}
}

func factsScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCiliumFactsReadsEverything(t *testing.T) {
	now := time.Now()
	objs := []client.Object{
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
			Data:       map[string]string{"enable-non-default-deny-policies": "true", "enable-policy": "default", "validate-network-policy": "true"},
		},
		&appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumAgentDaemonSet, Namespace: "kube-system"},
			Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
				{Name: "cilium-agent", Image: "quay.io/cilium/cilium:v1.20.5@sha256:0123"},
			}}}},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumOperatorDeployment, Namespace: "kube-system"},
			Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{
				{Name: "cilium-operator", Args: []string{"--validate-network-policy=false"}},
			}}}},
		},
		&coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Name: CiliumOperatorLease, Namespace: "kube-system"},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       ptr.To("op-1"),
				RenewTime:            &metav1.MicroTime{Time: now},
				LeaseDurationSeconds: ptr.To(int32(15)),
			},
		},
	}
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(objs...).Build()
	f, err := NewCiliumFacts(c, "kube-system", 0).Facts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !f.Cilium.Config.ShadowSafe() || f.Cilium.Config.EnablePolicy != "default" {
		t.Fatalf("config = %+v", f.Cilium.Config)
	}
	if f.Cilium.Version != "1.20.5" || f.CiliumMinor() != 20 {
		t.Fatalf("version = %q", f.Cilium.Version)
	}
	if !f.ValidatorDisabled {
		t.Fatal("the Deployment args must disable the validator")
	}
	if !f.Cilium.OperatorLeaseHeld {
		t.Fatal("the lease is held")
	}
}

func TestCiliumFactsDefaultsWhenNothingExists(t *testing.T) {
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).Build()
	f, err := NewCiliumFacts(c, "kube-system", 0).Facts(context.Background())
	if err != nil {
		t.Fatalf("NotFound must not be an error: %v", err)
	}
	if f.Cilium.Config.ShadowSafe() || f.Cilium.OperatorLeaseHeld || f.ValidatorDisabled || f.Cilium.Version != "unknown" {
		t.Fatalf("facts = %+v, want conservative defaults", f)
	}
}

// Design §16.3 item 8: candidates are safe only while
// enable-non-default-deny-policies is explicitly true. False, missing or
// unreadable is unsafe.
func TestCiliumFactsShadowSafety(t *testing.T) {
	for _, tc := range []struct {
		name string
		data map[string]string // nil: no cilium-config at all
		safe bool
	}{
		{"true", map[string]string{"enable-non-default-deny-policies": "true"}, true},
		{"false", map[string]string{"enable-non-default-deny-policies": "false"}, false},
		{"key missing", map[string]string{"enable-policy": "default"}, false},
		{"no cilium-config", nil, false},
		{"not a boolean", map[string]string{"enable-non-default-deny-policies": "maybe"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fake.NewClientBuilder().WithScheme(factsScheme(t))
			if tc.data != nil {
				b = b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
					Data:       tc.data,
				})
			}
			f, err := NewCiliumFacts(b.Build(), "kube-system", 0).Facts(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got := f.Cilium.Config.ShadowSafe(); got != tc.safe {
				t.Fatalf("ShadowSafe() = %v, want %v", got, tc.safe)
			}
		})
	}
}

// A read that fails with anything but NotFound is returned. Only a failed
// read of cilium-config can carry errCiliumConfigUnreadable, the one failure
// the reconciler acts on before it retries (design §16.3 item 8); Forbidden
// carries it at once.
func TestCiliumFactsMarksAnUnreadableConfig(t *testing.T) {
	failing := func(name string) client.Client {
		return fake.NewClientBuilder().WithScheme(factsScheme(t)).WithInterceptorFuncs(interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if key.Name == name {
					return apierrors.NewForbidden(schema.GroupResource{}, key.Name, errors.New("test fault"))
				}
				return c.Get(ctx, key, obj, opts...)
			},
		}).Build()
	}
	f, err := NewCiliumFacts(failing(CiliumConfigName), "kube-system", 0).Facts(context.Background())
	if !errors.Is(err, errCiliumConfigUnreadable) || !apierrors.IsForbidden(err) || f.Cilium.Config.ShadowSafe() {
		t.Fatalf("cilium-config unreadable: err = %v, ShadowSafe = %v", err, f.Cilium.Config.ShadowSafe())
	}
	_, err = NewCiliumFacts(failing(CiliumOperatorLease), "kube-system", 0).Facts(context.Background())
	if err == nil || errors.Is(err, errCiliumConfigUnreadable) {
		t.Fatalf("Lease unreadable: err = %v, want an error without errCiliumConfigUnreadable", err)
	}
}

// Failed reads of cilium-config (design §16.3 item 8): Forbidden is
// unreadable at once. Any other failure (a timeout, a 5xx) keeps the last
// value read, so the reconciler keeps the candidates, until reads have failed
// without a break for more than ciliumConfigGrace (2 minutes); then the
// setting is unreadable and the candidates go. A successful read restarts
// that clock. The ttl is the reconciler's 15 seconds, and every step comes
// after it expires, so the clock is shown to outlive the cache.
func TestCiliumFactsConfigReadFailures(t *testing.T) {
	var fault error
	cl := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
		Data:       map[string]string{"enable-non-default-deny-policies": "true"},
	}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if key.Name == CiliumConfigName && fault != nil {
				return fault
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	configMaps := schema.GroupResource{Resource: "configmaps"}
	timeout := apierrors.NewServerTimeout(configMaps, "get", 1)
	forbidden := apierrors.NewForbidden(configMaps, CiliumConfigName, errors.New("test fault"))
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	type step struct {
		at         time.Duration // after start
		fault      error         // nil: the read succeeds
		unreadable bool          // errCiliumConfigUnreadable: the reconciler deletes the candidates
		safe       bool          // ShadowSafe in the facts returned
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"a timeout for up to the grace keeps the last value", []step{
			{0, nil, false, true},
			{20 * time.Second, timeout, false, true},
			{80 * time.Second, timeout, false, true},
			{20*time.Second + ciliumConfigGrace, timeout, false, true},
		}},
		{"failing for more than the grace is unreadable", []step{
			{0, nil, false, true},
			{20 * time.Second, timeout, false, true},
			{20*time.Second + ciliumConfigGrace + time.Second, timeout, true, false},
		}},
		{"Forbidden is unreadable at once", []step{
			{0, nil, false, true},
			{20 * time.Second, forbidden, true, false},
		}},
		{"a successful read restarts the clock", []step{
			{0, timeout, false, false}, // nothing read yet: no last value, and nothing deleted
			{90 * time.Second, nil, false, true},
			{110 * time.Second, timeout, false, true},
			{110*time.Second + ciliumConfigGrace, timeout, false, true}, // 230s after the first failure
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := NewCiliumFacts(cl, "kube-system", 15*time.Second)
			for i, s := range tc.steps {
				fault = s.fault
				src.now = func() time.Time { return start.Add(s.at) }
				f, err := src.Facts(context.Background())
				if (err != nil) != (s.fault != nil) {
					t.Fatalf("step %d (%s): err = %v, want an error only while the read fails", i, s.at, err)
				}
				if got := errors.Is(err, errCiliumConfigUnreadable); got != s.unreadable {
					t.Fatalf("step %d (%s): unreadable = %v, want %v (err = %v)", i, s.at, got, s.unreadable, err)
				}
				if got := f.Cilium.Config.ShadowSafe(); got != s.safe {
					t.Fatalf("step %d (%s): ShadowSafe = %v, want %v", i, s.at, got, s.safe)
				}
			}
		})
	}
}

// A read that fails because the caller's own context ended (cancelled, or
// its deadline passed) says nothing about the cluster. Facts must not cache
// that error for the ttl, and readConfig must not count it toward
// ciliumConfigGrace: otherwise one impatient caller could make cilium-config
// unreadable and delete every candidate. A timeout from the client itself,
// while the caller's context is live, is still a transient failure.
func TestCiliumFactsCallerCancellation(t *testing.T) {
	var clientTimeout bool
	cl := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
		Data:       map[string]string{"enable-non-default-deny-policies": "true"},
	}).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if err := ctx.Err(); err != nil {
				return err // as a real client does once the context ends
			}
			if key.Name == CiliumConfigName && clientTimeout {
				return context.DeadlineExceeded // the client's own timeout
			}
			return c.Get(ctx, key, obj, opts...)
		},
	}).Build()
	start := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, cancel2 := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel2()

	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{{"cancelled", cancelled}, {"deadline passed", expired}} {
		t.Run(tc.name, func(t *testing.T) {
			clientTimeout = false
			src := NewCiliumFacts(cl, "kube-system", 15*time.Second)
			at := func(d time.Duration) { src.now = func() time.Time { return start.Add(d) } }

			// The caller's context ends before anything was read.
			at(0)
			if _, err := src.Facts(tc.ctx); err == nil {
				t.Fatal("a read with an ended context must fail")
			}
			// Not cached: a live caller within the ttl reads again.
			at(time.Second)
			f, err := src.Facts(context.Background())
			if err != nil || !f.Cilium.Config.ShadowSafe() {
				t.Fatalf("live read within the ttl: err = %v, ShadowSafe = %v; the cancellation was cached", err, f.Cilium.Config.ShadowSafe())
			}

			// Not counted: after more than the grace of cancelled reads, the
			// first real failure starts the clock.
			at(20 * time.Second)
			if _, err := src.Facts(tc.ctx); err == nil {
				t.Fatal("a read with an ended context must fail")
			}
			at(20*time.Second + ciliumConfigGrace + time.Second)
			if _, err := src.Facts(tc.ctx); err == nil || errors.Is(err, errCiliumConfigUnreadable) {
				t.Fatalf("cancelled read after the grace: err = %v, want an unmarked error", err)
			}
			clientTimeout = true
			at(40*time.Second + ciliumConfigGrace)
			f, err = src.Facts(context.Background())
			if err == nil || errors.Is(err, errCiliumConfigUnreadable) || !f.Cilium.Config.ShadowSafe() {
				t.Fatalf("first real failure: err = %v, ShadowSafe = %v; cancelled reads were counted toward the grace", err, f.Cilium.Config.ShadowSafe())
			}

			// The client's own timeout, with a live caller, still counts.
			at(40*time.Second + 2*ciliumConfigGrace + time.Second)
			if _, err := src.Facts(context.Background()); !errors.Is(err, errCiliumConfigUnreadable) {
				t.Fatalf("client timeouts for more than the grace: err = %v, want unreadable", err)
			}
		})
	}
}

func TestCiliumFactsConfigDisablesValidator(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "cilium"},
		Data:       map[string]string{"validate-network-policy": "false"},
	}
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(cm).Build()
	f, _ := NewCiliumFacts(c, "cilium", 0).Facts(context.Background())
	if !f.ValidatorDisabled || f.Cilium.Namespace != "cilium" {
		t.Fatalf("facts = %+v", f)
	}
}

func TestCiliumFactsCachesForTTL(t *testing.T) {
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: CiliumConfigName, Namespace: "kube-system"},
		Data:       map[string]string{"enable-non-default-deny-policies": "true"},
	}
	c := fake.NewClientBuilder().WithScheme(factsScheme(t)).WithObjects(cm).Build()
	src := NewCiliumFacts(c, "kube-system", time.Minute)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	src.now = func() time.Time { return now }
	if f, _ := src.Facts(context.Background()); !f.Cilium.Config.ShadowSafe() {
		t.Fatal("first read")
	}
	cm.Data["enable-non-default-deny-policies"] = "false"
	if err := c.Update(context.Background(), cm); err != nil {
		t.Fatal(err)
	}
	if f, _ := src.Facts(context.Background()); !f.Cilium.Config.ShadowSafe() {
		t.Fatal("within the ttl the cached value is returned")
	}
	now = now.Add(2 * time.Minute)
	if f, _ := src.Facts(context.Background()); f.Cilium.Config.ShadowSafe() {
		t.Fatal("after the ttl the facts are read again")
	}
}
