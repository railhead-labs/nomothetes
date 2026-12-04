package cli

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/envelope"
)

// Kube holds the clients for one kubeconfig context. Nothing contacts the
// API server until a client is used.
type Kube struct {
	Context string
	// Server is the API server URL from the kubeconfig.
	Server string
	Config *rest.Config
	// Client is a controller-runtime client whose scheme has the core types and v1alpha1.
	Client    client.Client
	Clientset kubernetes.Interface
	Dynamic   dynamic.Interface
	// Warnings collects every API warning sent on this Kube's clients.
	Warnings *WarningCollector
}

// Scheme returns a scheme with the client-go types and v1alpha1.
func Scheme() (*runtime.Scheme, error) {
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		return nil, err
	}
	if err := v1alpha1.AddToScheme(s); err != nil {
		return nil, err
	}
	return s, nil
}

// NewKube loads kubeconfig (or KUBECONFIG and the default rules when it is "")
// and builds clients for contextName. contextName is required: nomo never
// falls back to the current context.
func NewKube(kubeconfig, contextName string) (*Kube, error) {
	if contextName == "" {
		return nil, errors.New("--context is required; nomo never uses the current context")
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	raw, err := rules.Load()
	if err != nil {
		return nil, fmt.Errorf("load kubeconfig: %w", err)
	}
	if _, ok := raw.Contexts[contextName]; !ok {
		return nil, fmt.Errorf("context %q not found in kubeconfig", contextName)
	}
	cfg, err := clientcmd.NewNonInteractiveClientConfig(*raw, contextName, &clientcmd.ConfigOverrides{}, rules).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("context %q: %w", contextName, err)
	}
	return newKubeFromConfig(contextName, cfg)
}

func newKubeFromConfig(contextName string, cfg *rest.Config) (*Kube, error) {
	cfg = rest.CopyConfig(cfg)
	warnings := &WarningCollector{}
	cfg.WarningHandler = nil
	cfg.WarningHandlerWithContext = warnings
	cfg.UserAgent = "nomo"
	scheme, err := Scheme()
	if err != nil {
		return nil, err
	}
	// Without Log, client.New uses controller-runtime's global logger, which
	// prints a stack trace to stderr if SetLogger was not called within 30
	// seconds of start. logr.Discard() would not help: client.New treats it
	// as unset.
	c, err := client.New(cfg, client.Options{Scheme: scheme, Log: logr.New(ctrllog.NullLogSink{})})
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Kube{Context: contextName, Server: cfg.Host, Config: cfg, Client: c, Clientset: cs, Dynamic: dyn, Warnings: warnings}, nil
}

// WarningCollector replaces client-go's default warning handler, so API
// warnings reach observed.serverMessages instead of stderr.
type WarningCollector struct {
	mu       sync.Mutex
	messages []string
}

// HandleWarningHeaderWithContext implements rest.WarningHandlerWithContext.
func (w *WarningCollector) HandleWarningHeaderWithContext(_ context.Context, code int, _ string, text string) {
	if code != 299 || text == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.messages = append(w.messages, text)
}

// Drain returns the collected warnings and clears them.
func (w *WarningCollector) Drain() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.messages
	w.messages = nil
	return out
}

// DrainInto moves the collected warnings into env.Observed.ServerMessages.
func (w *WarningCollector) DrainInto(env *envelope.Envelope) {
	for _, m := range w.Drain() {
		env.AddServerMessage(m)
	}
}
