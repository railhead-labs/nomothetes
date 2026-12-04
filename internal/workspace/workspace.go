// Package workspace reads nomothetes.yaml, the workspace file at the root of
// the GitOps repository (design §6), and resolves a live cluster to its class.
// Claude can edit this file, so the class is friction; RBAC is the boundary.
package workspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	goyaml "go.yaml.in/yaml/v2"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	sigsjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

// FileName is the workspace file name at the repository root.
const FileName = "nomothetes.yaml"

// DefaultLayout is used when the file sets no layout.
const DefaultLayout = "nomothetes/{cluster}/{namespace}/{kind}-{name}.yaml"

// ClusterScopeDir replaces {namespace} for ClusterManagedPolicy files.
const ClusterScopeDir = "_cluster"

// Class is a cluster class. An unknown cluster counts as ClassProd.
type Class string

const (
	ClassDev   Class = "dev"
	ClassStage Class = "stage"
	ClassProd  Class = "prod"
)

// Delivery is how changes reach a cluster.
type Delivery string

const (
	DeliveryDirect Delivery = "direct" // `nomo apply`
	DeliveryGitOps Delivery = "gitops" // `nomo gitops write`, a PR and Argo CD or Flux
)

// Cluster is one workspace cluster entry.
type Cluster struct {
	Name     string   `json:"name"`
	Context  string   `json:"context"`
	Class    Class    `json:"class"`
	Delivery Delivery `json:"delivery"`
	// ClusterUID is the uid of the cluster's kube-system namespace.
	ClusterUID string `json:"clusterUID"`
	// Server, when set, must also equal the live API server URL.
	Server string `json:"server,omitempty"`
}

// GateSet holds gate values. Unset fields inherit (see EffectiveGates).
type GateSet struct {
	MinObserve         *metav1.Duration `json:"minObserve,omitempty"`
	MaxWouldDrop       *int64           `json:"maxWouldDrop,omitempty"`
	MaxIncompleteHours *int32           `json:"maxIncompleteHours,omitempty"`
	MaxTransitionShare *float64         `json:"maxTransitionShare,omitempty"`
	RequireTraffic     *bool            `json:"requireTraffic,omitempty"`
}

// Gates is the `gates` section. M2 enforces the values; M0 only parses them.
type Gates struct {
	Default         GateSet  `json:"default,omitempty"`
	Dev             GateSet  `json:"dev,omitempty"`
	Stage           GateSet  `json:"stage,omitempty"`
	Prod            GateSet  `json:"prod,omitempty"`
	BypassApprovers []string `json:"bypassApprovers,omitempty"`
}

// Workspace is the parsed nomothetes.yaml.
type Workspace struct {
	Clusters []Cluster  `json:"clusters"`
	Layout   string     `json:"layout,omitempty"`
	Waves    [][]string `json:"waves,omitempty"`
	Gates    Gates      `json:"gates,omitempty"`
}

// EffectiveGateSet is a fully resolved gate set.
type EffectiveGateSet struct {
	MinObserve         metav1.Duration
	MaxWouldDrop       int64
	MaxIncompleteHours int32
	MaxTransitionShare float64
	RequireTraffic     bool
}

// BuiltinGates apply when the workspace sets nothing (decision 16.2 #9).
// Prod additionally defaults MinObserve to BuiltinProdMinObserve.
var BuiltinGates = EffectiveGateSet{
	MinObserve:         metav1.Duration{Duration: 24 * time.Hour},
	MaxWouldDrop:       0,
	MaxIncompleteHours: 2,
	MaxTransitionShare: 0.1,
	RequireTraffic:     true,
}

// BuiltinProdMinObserve is the built-in prod observation window.
const BuiltinProdMinObserve = 72 * time.Hour

var (
	labelRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	kindRE  = regexp.MustCompile(`^[a-z0-9]+$`)
	tokenRE = regexp.MustCompile(`\{[a-z]+\}`)
	// layoutTextRE is what the layout may hold outside its tokens.
	layoutTextRE = regexp.MustCompile(`^[A-Za-z0-9._/-]*$`)
)

// Load reads and parses a workspace file.
func Load(path string) (*Workspace, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	w, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return w, nil
}

// Parse decodes a workspace strictly, fills the default layout and validates it.
func Parse(data []byte) (*Workspace, error) {
	// YAMLToJSONStrict converts only the first document and drops the rest,
	// so a "---" line before waves: would hide the waves from nomo while a
	// reviewer still reads them.
	dec := goyaml.NewDecoder(bytes.NewReader(data))
	var first, extra any
	if err := dec.Decode(&first); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the workspace file must hold exactly one YAML document")
	}
	// yaml.UnmarshalStrict decodes through encoding/json, which matches keys
	// without regard to case, so a hidden `clusteruid` or `minobserve` could
	// override the key a reviewer reads. sigs.k8s.io/json matches
	// case-sensitively and reports duplicate and unknown fields.
	j, err := yaml.YAMLToJSONStrict(data)
	if err != nil {
		return nil, err
	}
	var w Workspace
	strict, err := sigsjson.UnmarshalStrict(j, &w, sigsjson.DisallowDuplicateFields, sigsjson.DisallowUnknownFields)
	if err == nil && len(strict) > 0 {
		// One line, not errors.Join: findings sanitize newlines away, which
		// would run the messages together.
		msgs := make([]string, len(strict))
		for i, e := range strict {
			msgs[i] = e.Error()
		}
		err = errors.New(strings.Join(msgs, "; "))
	}
	if err != nil {
		return nil, err
	}
	if w.Layout == "" {
		w.Layout = DefaultLayout
	}
	if err := w.Validate(); err != nil {
		return nil, err
	}
	return &w, nil
}

// Validate checks names, classes, deliveries, uniqueness, waves, layout and gates.
func (w *Workspace) Validate() error {
	names, uids := map[string]bool{}, map[string]bool{}
	for i, c := range w.Clusters {
		switch {
		case !labelRE.MatchString(c.Name) || len(c.Name) > 63:
			return fmt.Errorf("clusters[%d]: name %q must be a DNS-1123 label", i, c.Name)
		case c.Context == "":
			return fmt.Errorf("clusters[%d]: context is required", i)
		case c.Class != ClassDev && c.Class != ClassStage && c.Class != ClassProd:
			return fmt.Errorf("clusters[%d]: class must be dev, stage or prod", i)
		case c.Delivery != DeliveryDirect && c.Delivery != DeliveryGitOps:
			return fmt.Errorf("clusters[%d]: delivery must be direct or gitops", i)
		case c.ClusterUID == "":
			return fmt.Errorf("clusters[%d]: clusterUID is required", i)
		case names[c.Name]:
			return fmt.Errorf("clusters[%d]: duplicate name %q", i, c.Name)
		case uids[c.ClusterUID]:
			return fmt.Errorf("clusters[%d]: duplicate clusterUID", i)
		}
		names[c.Name], uids[c.ClusterUID] = true, true
	}
	inWave := map[string]bool{}
	for i, wave := range w.Waves {
		for _, n := range wave {
			if !names[n] {
				return fmt.Errorf("waves[%d]: unknown cluster %q", i, n)
			}
			if inWave[n] {
				return fmt.Errorf("waves[%d]: cluster %q is in more than one wave", i, n)
			}
			inWave[n] = true
		}
	}
	if err := validateLayout(w.Layout); err != nil {
		return err
	}
	for name, g := range map[string]GateSet{"default": w.Gates.Default, "dev": w.Gates.Dev, "stage": w.Gates.Stage, "prod": w.Gates.Prod} {
		if err := g.validate(); err != nil {
			return fmt.Errorf("gates.%s: %w", name, err)
		}
	}
	return nil
}

func (g GateSet) validate() error {
	switch {
	case g.MinObserve != nil && g.MinObserve.Duration < 0:
		return fmt.Errorf("minObserve must not be negative")
	case g.MaxWouldDrop != nil && *g.MaxWouldDrop < 0:
		return fmt.Errorf("maxWouldDrop must not be negative")
	case g.MaxIncompleteHours != nil && *g.MaxIncompleteHours < 0:
		return fmt.Errorf("maxIncompleteHours must not be negative")
	case g.MaxTransitionShare != nil && (*g.MaxTransitionShare < 0 || *g.MaxTransitionShare > 1):
		return fmt.Errorf("maxTransitionShare must be between 0 and 1")
	}
	return nil
}

func validateLayout(layout string) error {
	if !strings.HasSuffix(layout, ".yaml") {
		return fmt.Errorf("layout must end in .yaml")
	}
	// gitops write joins Path's result to the repository directory, so the
	// layout must stay inside it. An absolute layout has an empty first segment.
	for _, seg := range strings.Split(layout, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("layout must be a relative path inside the repository")
		}
	}
	seen := map[string]int{}
	for _, tok := range tokenRE.FindAllString(layout, -1) {
		seen[tok]++
	}
	for _, want := range []string{"{cluster}", "{namespace}", "{kind}", "{name}"} {
		if seen[want] != 1 {
			return fmt.Errorf("layout must contain %s exactly once", want)
		}
		delete(seen, want)
	}
	for tok := range seen {
		return fmt.Errorf("layout has unknown token %s", tok)
	}
	if !layoutTextRE.MatchString(tokenRE.ReplaceAllString(layout, "")) {
		return fmt.Errorf("layout may contain only letters, digits, '.', '_', '-', '/' and the tokens {cluster}, {namespace}, {kind} and {name}")
	}
	return nil
}

// Resolve maps a live cluster to its workspace entry and class. An entry
// matches when ClusterUID is equal and, if the entry sets Server, the server
// is equal too. No match, or a nil workspace, returns ClassProd and false.
func (w *Workspace) Resolve(clusterUID, server string) (Cluster, Class, bool) {
	if w != nil {
		for _, c := range w.Clusters {
			if c.ClusterUID == clusterUID && (c.Server == "" || c.Server == server) {
				return c, c.Class, true
			}
		}
	}
	return Cluster{}, ClassProd, false
}

// WaveOf returns the 0-based wave index of a cluster name.
func (w *Workspace) WaveOf(cluster string) (int, bool) {
	for i, wave := range w.Waves {
		for _, n := range wave {
			if n == cluster {
				return i, true
			}
		}
	}
	return 0, false
}

// EffectiveGates resolves the gates for a class. Layers, lowest first:
// BuiltinGates, workspace default, the built-in prod window (prod only), the
// workspace entry for the class. So only gates.prod can lower the prod window.
func (w *Workspace) EffectiveGates(class Class) EffectiveGateSet {
	e := BuiltinGates
	e.apply(w.Gates.Default)
	switch class {
	case ClassDev:
		e.apply(w.Gates.Dev)
	case ClassStage:
		e.apply(w.Gates.Stage)
	default:
		e.MinObserve = metav1.Duration{Duration: BuiltinProdMinObserve}
		e.apply(w.Gates.Prod)
	}
	return e
}

func (e *EffectiveGateSet) apply(g GateSet) {
	if g.MinObserve != nil {
		e.MinObserve = *g.MinObserve
	}
	if g.MaxWouldDrop != nil {
		e.MaxWouldDrop = *g.MaxWouldDrop
	}
	if g.MaxIncompleteHours != nil {
		e.MaxIncompleteHours = *g.MaxIncompleteHours
	}
	if g.MaxTransitionShare != nil {
		e.MaxTransitionShare = *g.MaxTransitionShare
	}
	if g.RequireTraffic != nil {
		e.RequireTraffic = *g.RequireTraffic
	}
}

// PathInfo is what MatchPath extracts from a repository path. Namespace is
// "" for a ClusterManagedPolicy file. Kind is lowercase.
type PathInfo struct {
	Cluster   string
	Namespace string
	Kind      string
	Name      string
}

// Path returns the repository path of a policy file under the layout.
// namespace "" means a ClusterManagedPolicy (directory ClusterScopeDir).
// kind is the child kind, for example CiliumNetworkPolicy; it is lowercased.
func (w *Workspace) Path(cluster, namespace, kind, name string) (string, error) {
	ns := namespace
	if ns == "" {
		ns = ClusterScopeDir
	} else if !labelRE.MatchString(ns) {
		return "", fmt.Errorf("invalid namespace %q", namespace)
	}
	kind = strings.ToLower(kind)
	switch {
	case !labelRE.MatchString(cluster):
		return "", fmt.Errorf("invalid cluster name %q", cluster)
	case !kindRE.MatchString(kind):
		return "", fmt.Errorf("invalid kind %q", kind)
	case !labelRE.MatchString(name):
		return "", fmt.Errorf("invalid name %q", name)
	}
	r := strings.NewReplacer("{cluster}", cluster, "{namespace}", ns, "{kind}", kind, "{name}", name)
	return r.Replace(w.Layout), nil
}

// MatchPath parses a repository-relative path (forward slashes) against the layout.
func (w *Workspace) MatchPath(path string) (PathInfo, bool) {
	groups := map[string]string{
		"{cluster}":   `(?P<cluster>[a-z0-9]([-a-z0-9]*[a-z0-9])?)`,
		"{namespace}": `(?P<namespace>` + ClusterScopeDir + `|[a-z0-9]([-a-z0-9]*[a-z0-9])?)`,
		"{kind}":      `(?P<kind>[a-z0-9]+)`,
		"{name}":      `(?P<name>[a-z0-9]([-a-z0-9]*[a-z0-9])?)`,
	}
	var b strings.Builder
	b.WriteString("^")
	rest := w.Layout
	for {
		loc := tokenRE.FindStringIndex(rest)
		if loc == nil {
			b.WriteString(regexp.QuoteMeta(rest))
			break
		}
		b.WriteString(regexp.QuoteMeta(rest[:loc[0]]))
		b.WriteString(groups[rest[loc[0]:loc[1]]])
		rest = rest[loc[1]:]
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return PathInfo{}, false
	}
	m := re.FindStringSubmatch(path)
	if m == nil {
		return PathInfo{}, false
	}
	info := PathInfo{
		Cluster:   m[re.SubexpIndex("cluster")],
		Namespace: m[re.SubexpIndex("namespace")],
		Kind:      m[re.SubexpIndex("kind")],
		Name:      m[re.SubexpIndex("name")],
	}
	if info.Namespace == ClusterScopeDir {
		info.Namespace = ""
	}
	return info, true
}

// LiveClusterUID returns the uid of the kube-system namespace, which
// Nomothetes uses as the cluster's identity.
func LiveClusterUID(ctx context.Context, c corev1client.NamespacesGetter) (string, error) {
	ns, err := c.Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("read kube-system namespace: %w", err)
	}
	return string(ns.UID), nil
}
