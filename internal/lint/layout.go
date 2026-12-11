package lint

import (
	"fmt"
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/findings"
	"github.com/nomothetes/nomothetes/internal/workspace"
)

// layoutFindings checks one ManagedPolicy or ClusterManagedPolicy against the
// workspace layout (LAYOUT-001). rel is the repository-relative path.
func layoutFindings(rel string, p v1alpha1.PolicyObject, ws *workspace.Workspace, f emit) []findings.Finding {
	info, ok := ws.MatchPath(rel)
	if !ok {
		return []findings.Finding{f(findings.LAYOUT001, "the path does not match the workspace layout "+ws.Layout)}
	}
	var problems []string
	if _, found := clusterByName(ws, info.Cluster); !found {
		problems = append(problems, fmt.Sprintf("cluster %q is not in the workspace", info.Cluster))
	}
	switch {
	case p.ClusterScoped() && info.Namespace != "":
		problems = append(problems, "a ClusterManagedPolicy must be under "+workspace.ClusterScopeDir)
	case !p.ClusterScoped() && info.Namespace == "":
		problems = append(problems, "a ManagedPolicy must not be under "+workspace.ClusterScopeDir)
	case !p.ClusterScoped() && p.GetNamespace() != info.Namespace:
		problems = append(problems, fmt.Sprintf("metadata.namespace %q does not match the path namespace %q", p.GetNamespace(), info.Namespace))
	}
	if p.GetName() != info.Name {
		problems = append(problems, fmt.Sprintf("metadata.name %q does not match the path name %q", p.GetName(), info.Name))
	}
	if kind := embeddedKind(p); kind != "" && strings.ToLower(kind) != info.Kind {
		problems = append(problems, fmt.Sprintf("kind %q does not match the path kind %q", kind, info.Kind))
	}
	if len(problems) == 0 {
		return nil
	}
	return []findings.Finding{f(findings.LAYOUT001, strings.Join(problems, "; "))}
}

// embeddedKind returns the kind of spec.resource, else of spec.candidate, or "".
func embeddedKind(p v1alpha1.PolicyObject) string {
	if u, err := p.PolicySpec().ResourceObject(); err == nil && u != nil {
		return u.GetKind()
	}
	if u, err := p.PolicySpec().CandidateObject(); err == nil && u != nil {
		return u.GetKind()
	}
	return ""
}

func clusterByName(ws *workspace.Workspace, name string) (workspace.Cluster, bool) {
	for _, c := range ws.Clusters {
		if c.Name == name {
			return c, true
		}
	}
	return workspace.Cluster{}, false
}
