package controller

import (
	"context"
	"fmt"
	"slices"
	"time"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/admission"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// Default listen addresses. They match the chart (M0.04): health 8081,
// metrics 8082; M1's query API takes 8080.
const (
	DefaultMetricsAddr = ":8082"
	DefaultHealthAddr  = ":8081"
)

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

// ManagerOptions are the process-level settings of NewManager.
type ManagerOptions struct {
	// MetricsAddr is the metrics listen address; "0" disables it.
	MetricsAddr string
	// HealthAddr serves /healthz and /readyz; "0" disables it.
	HealthAddr string
	// LeaderElection enables the Lease v1alpha1.LeaderElectionID in
	// cfg.Namespace, released on cancel.
	LeaderElection bool
}

// childSelector selects objects the operator renders.
var childSelector = labels.SelectorFromSet(labels.Set{v1alpha1.LabelManagedBy: v1alpha1.LabelManagedByValue})

// metadataOf returns an empty PartialObjectMetadata of kind k.
func metadataOf(k kinds.Kind) *metav1.PartialObjectMetadata {
	m := &metav1.PartialObjectMetadata{}
	m.SetGroupVersionKind(k.GVK())
	return m
}

// servedChildKinds returns the enabled child kinds the cluster serves now.
// The manager watches only these: an informer on an unserved kind stops the
// manager from starting. A kind installed later is still reconciled through
// uncached reads, on MP changes and on the resync interval.
func servedChildKinds(disc discovery.DiscoveryInterface, cfg *opconfig.Config) ([]kinds.Kind, error) {
	var out []kinds.Kind
	for _, k := range []kinds.Kind{kinds.CiliumNetworkPolicy, kinds.CiliumClusterwideNetworkPolicy} {
		if !cfg.Kinds.Enabled(k.Family) {
			continue
		}
		list, err := disc.ServerResourcesForGroupVersion(k.APIVersion())
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("discovery %s: %w", k.APIVersion(), err)
		}
		for _, r := range list.APIResources {
			if r.Name == k.Resource && r.Kind == k.Kind {
				out = append(out, k)
				break
			}
		}
	}
	return out, nil
}

// NewManager builds the operator's manager. The child informers are
// metadata-only, see only objects labelled managed-by=nomothetes, and exist
// only for kinds served at start-up.
func NewManager(restCfg *rest.Config, cfg *opconfig.Config, o ManagerOptions) (ctrl.Manager, error) {
	scheme, err := Scheme()
	if err != nil {
		return nil, err
	}
	disc, err := discovery.NewDiscoveryClientForConfig(restCfg)
	if err != nil {
		return nil, err
	}
	served, err := servedChildKinds(disc, cfg)
	if err != nil {
		return nil, err
	}
	byObject := map[client.Object]cache.ByObject{}
	for _, k := range served {
		byObject[metadataOf(k)] = cache.ByObject{Label: childSelector}
	}
	return ctrl.NewManager(restCfg, ctrl.Options{
		Scheme:                        scheme,
		Cache:                         cache.Options{ByObject: byObject},
		Metrics:                       metricsserver.Options{BindAddress: o.MetricsAddr},
		HealthProbeBindAddress:        o.HealthAddr,
		LeaderElection:                o.LeaderElection,
		LeaderElectionID:              v1alpha1.LeaderElectionID,
		LeaderElectionNamespace:       cfg.Namespace,
		LeaderElectionReleaseOnCancel: true,
	})
}

// Options configures Setup. Only Config is required.
type Options struct {
	Config *opconfig.Config
	// Guard defaults to admission.NewGuard(mgr.GetClient(), Config). The
	// cached client is enough: the controllers watch every VAP and binding.
	Guard admission.Guard
	// Protected defaults to admission.CheckProtected.
	Protected ProtectedFunc
	// Facts defaults to NewCiliumFacts(mgr.GetAPIReader(), Config.Cilium.Namespace, 15s).
	Facts FactsSource
	// PollInterval is how often a pending probe or verdict is re-read. Default 2s.
	PollInterval time.Duration
	// KindCacheTTL is how long discovery and access-review answers are kept.
	// 0 means the default, 5m; a negative value disables the cache.
	KindCacheTTL time.Duration
	// Now defaults to time.Now.
	Now func() time.Time
}

// Setup registers the ManagedPolicy and ClusterManagedPolicy controllers
// and the probe sweeper with mgr.
func Setup(mgr ctrl.Manager, o Options) error {
	if o.Config == nil {
		return fmt.Errorf("controller: Options.Config is required")
	}
	cfg := o.Config
	if o.Guard == nil {
		o.Guard = admission.NewGuard(mgr.GetClient(), cfg)
	}
	if o.Protected == nil {
		o.Protected = admission.CheckProtected
	}
	if o.Facts == nil {
		o.Facts = NewCiliumFacts(mgr.GetAPIReader(), cfg.Cilium.Namespace, 15*time.Second)
	}
	if o.PollInterval <= 0 {
		o.PollInterval = 2 * time.Second
	}
	if o.KindCacheTTL < 0 {
		o.KindCacheTTL = 0
	} else if o.KindCacheTTL == 0 {
		o.KindCacheTTL = 5 * time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}

	// Child writes use their own uncached client whose warning handler
	// records each request's warnings in that request's context.
	wcfg := rest.CopyConfig(mgr.GetConfig())
	wcfg.WarningHandler = nil
	wcfg.WarningHandlerWithContext = contextWarningHandler{}
	writer, err := client.New(wcfg, client.Options{Scheme: mgr.GetScheme(), Mapper: mgr.GetRESTMapper()})
	if err != nil {
		return err
	}
	writer = client.WithFieldOwner(writer, v1alpha1.FieldManagerOperator)
	disc, err := discovery.NewDiscoveryClientForConfig(mgr.GetConfig())
	if err != nil {
		return err
	}
	served, err := servedChildKinds(disc, cfg)
	if err != nil {
		return err
	}
	checker := NewKindChecker(disc, writer, cfg, o.KindCacheTTL)
	checker.now = o.Now
	cached := client.WithFieldOwner(mgr.GetClient(), v1alpha1.FieldManagerOperator)
	recorder := mgr.GetEventRecorder(v1alpha1.FieldManagerOperator)

	newReconciler := func(kind string) *Reconciler {
		return &Reconciler{
			kind: kind, cache: cached, reader: mgr.GetAPIReader(), writer: writer, cfg: cfg,
			guard: o.Guard, protected: o.Protected, facts: o.Facts, kinds: checker,
			recorder: recorder, drift: newDriftTracker(DriftWindow), now: o.Now, poll: o.PollInterval,
		}
	}
	type spec struct {
		name  string
		owner client.Object
		list  func() client.ObjectList
		child kinds.Kind
		kind  string
	}
	for _, s := range []spec{
		{"managedpolicy", &v1alpha1.ManagedPolicy{}, func() client.ObjectList { return &v1alpha1.ManagedPolicyList{} }, kinds.CiliumNetworkPolicy, v1alpha1.KindManagedPolicy},
		{"clustermanagedpolicy", &v1alpha1.ClusterManagedPolicy{}, func() client.ObjectList { return &v1alpha1.ClusterManagedPolicyList{} }, kinds.CiliumClusterwideNetworkPolicy, v1alpha1.KindClusterManagedPolicy},
	} {
		enqueueAll := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
			return listRequests(ctx, mgr.GetClient(), s.list())
		})
		b := ctrl.NewControllerManagedBy(mgr).
			Named(s.name).
			For(s.owner, builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}))).
			Watches(&admissionregistrationv1.ValidatingAdmissionPolicy{}, enqueueAll, builder.WithPredicates(guardObjects)).
			Watches(&admissionregistrationv1.ValidatingAdmissionPolicyBinding{}, enqueueAll, builder.WithPredicates(guardObjects))
		if slices.Contains(served, s.child) {
			b = b.WatchesMetadata(metadataOf(s.child),
				handler.EnqueueRequestForOwner(mgr.GetScheme(), mgr.GetRESTMapper(), s.owner, handler.OnlyControllerOwner()),
				builder.WithPredicates(predicate.NewPredicateFuncs(func(o client.Object) bool {
					return childSelector.Matches(labels.Set(o.GetLabels()))
				})))
		}
		if err := b.Complete(newReconciler(s.kind)); err != nil {
			return err
		}
	}
	return mgr.Add(&ProbeSweeper{reader: mgr.GetAPIReader(), writer: writer, cfg: cfg, now: o.Now})
}

// guardObjects passes only the three Nomothetes VAPs and their bindings.
var guardObjects = predicate.NewPredicateFuncs(func(o client.Object) bool {
	return slices.Contains(admission.PolicyNames, o.GetName())
})

// listRequests returns one request per object in list.
func listRequests(ctx context.Context, c client.Reader, list client.ObjectList) []reconcile.Request {
	if err := c.List(ctx, list); err != nil {
		return nil
	}
	var out []reconcile.Request
	_ = meta.EachListItem(list, func(obj runtime.Object) error {
		if o, ok := obj.(client.Object); ok {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: o.GetNamespace(), Name: o.GetName()}})
		}
		return nil
	})
	return out
}
