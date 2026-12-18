package admission

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/nomothetes/nomothetes/api/v1alpha1"
	"github.com/nomothetes/nomothetes/internal/kinds"
	"github.com/nomothetes/nomothetes/internal/opconfig"
)

// literals holds the CEL source text of every value that comes from the
// operator configuration. Each one is the whole expression of one VAP
// variable, so the chart can template exactly these and nothing else.
type literals struct {
	OperatorUser        string // CEL string
	SystemDeleters      string // CEL list of strings
	GitOpsAppliers      string
	BreakGlassGroups    string
	ProtectedNamespaces string
	EnabledResources    string // "group/resource" of every kind in an enabled family
}

// celString returns s as a CEL string literal. A JSON string is a valid CEL
// string literal, and Helm's toJson produces the same bytes.
func celString(s string) string {
	b, _ := json.Marshal(s) // a string always marshals
	return string(b)
}

// celStringList returns ss as a CEL list literal, "[]" for nil.
func celStringList(ss []string) string {
	if ss == nil {
		ss = []string{}
	}
	b, _ := json.Marshal(ss)
	return string(b)
}

// operatorUsername is the operator ServiceAccount's username in namespace ns.
func operatorUsername(ns string) string {
	return "system:serviceaccount:" + ns + ":" + v1alpha1.OperatorServiceAccount
}

// enabledResources lists "group/resource" for every kind of every enabled
// family, in opconfig.Kinds.EnabledFamilies order, then kinds.All order.
func enabledResources(k opconfig.Kinds) []string {
	out := []string{}
	for _, f := range k.EnabledFamilies() {
		for _, kd := range kinds.All {
			if kd.Family == f {
				out = append(out, kd.Group+"/"+kd.Resource)
			}
		}
	}
	return out
}

func literalsFor(cfg *opconfig.Config) (literals, error) {
	if cfg == nil {
		return literals{}, fmt.Errorf("admission: nil config")
	}
	if err := cfg.Validate(); err != nil {
		return literals{}, fmt.Errorf("admission: %w", err)
	}
	return literals{
		OperatorUser:        celString(operatorUsername(cfg.Namespace)),
		SystemDeleters:      celStringList(cfg.AdmissionPolicy.SystemDeleters),
		GitOpsAppliers:      celStringList(cfg.AdmissionPolicy.GitOpsAppliers),
		BreakGlassGroups:    celStringList(cfg.AdmissionPolicy.BreakGlassGroups),
		ProtectedNamespaces: celStringList(cfg.ProtectedSet()),
		EnabledResources:    celStringList(enabledResources(cfg.Kinds)),
	}, nil
}

// kindMapLiteral is a CEL map from "apiVersion/kind" to [group, resource] for
// every in-scope kind. It does not depend on the configuration.
func kindMapLiteral() string {
	parts := make([]string, 0, len(kinds.All))
	for _, k := range kinds.All {
		parts = append(parts, celString(k.APIVersion()+"/"+k.Kind)+": "+celStringList([]string{k.Group, k.Resource}))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}
